// SPDX-License-Identifier: MIT OR Apache-2.0
//! Data traffic as evidence that a probe-silent link still delivers.
//!
//! When a peer's access link is saturated its probes are lost for hundreds of milliseconds while
//! data packets keep arriving. Only the receiving node can tell that apart from a cut, by the RX
//! byte counters of the peer's tunnel interfaces. A cut stops both.
//!
//! [`DataLiveness::sample`] and [`DataLiveness::judge`] are all the daemon calls, so the replay tests
//! below run the same sequence.

use std::collections::{BTreeMap, BTreeSet};

use veer_common::{AdjConfig, NodeId, TransportId};
use veer_probe::netlink_stats::LinkBytesMap;
use veer_probe::stats::IncomingEdgeStats;

use crate::compute::declare_silent_peers;

type Incoming = BTreeMap<(NodeId, TransportId), IncomingEdgeStats>;

/// Time between two counter samples of a followed peer. From the first one, 1.3 probe intervals
/// after the peer was last heard, two fit well before the 3.5-interval silence threshold.
const SAMPLE_INTERVAL_NS: i64 = 70_000_000;
/// Growth between two samples that counts as traffic. Above a WireGuard keepalive or handshake
/// message, below the ACK stream of any bulk transfer.
const MIN_GROWTH_BYTES: u64 = 500;
/// Data or probes that arrived longer ago than this say nothing about the present.
const EVIDENCE_TTL_NS: i64 = 250_000_000;
/// A peer unheard for longer is no longer sampled, declared down or not: at 200 ms probing the
/// 2 s hold ends 2.7 s after the last probe.
const FOLLOW_MAX_NS: i64 = 5_000_000_000;
/// Slowest probing for which a peer is followed.
const MAX_INTERVAL_MS: u64 = 200;

#[derive(Debug, Clone, Copy)]
struct PeerRx {
    bytes: u64,
    ts_ns: i64,
    grew_at_ns: Option<i64>,
}

/// What the probes say about one peer, over all its transports.
struct ProbeView {
    peer: NodeId,
    last_rx_ns: i64,
    overdue_from_ns: i64,
    silent: bool,
}

/// Follows the RX counters of peers whose probes are overdue or silent, until they are heard again
/// or declared down.
#[derive(Debug, Default)]
pub(crate) struct DataLiveness {
    peers: BTreeMap<NodeId, PeerRx>,
    last_request_ns: i64,
}

impl DataLiveness {
    /// When the next counter dump should be requested, or `None` if no peer needs one.
    pub(crate) fn next_request_ns(
        &self,
        incoming: &Incoming,
        declared: &BTreeSet<NodeId>,
    ) -> Option<i64> {
        let earliest = self.last_request_ns.saturating_add(SAMPLE_INTERVAL_NS);
        probe_views(incoming)
            .filter(|v| !declared.contains(&v.peer))
            .filter(|v| earliest <= v.last_rx_ns.saturating_add(FOLLOW_MAX_NS))
            .map(|v| {
                if v.silent {
                    earliest
                } else {
                    earliest.max(v.overdue_from_ns)
                }
            })
            .min()
    }

    /// Runs when `next_request_ns` is due: takes in the newest snapshot, then requests another.
    pub(crate) fn sample(
        &mut self,
        adjs: &[AdjConfig],
        incoming: &Incoming,
        declared: &BTreeSet<NodeId>,
        latest: impl FnOnce() -> (LinkBytesMap, i64),
        request: impl FnOnce(),
        now_ns: i64,
    ) {
        self.absorb(adjs, incoming, declared, latest, now_ns);
        self.last_request_ns = now_ns;
        request();
    }

    /// The silence verdict: updates since when each peer is probe-silent and which of them count as
    /// down.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn judge(
        &mut self,
        adjs: &[AdjConfig],
        incoming: &Incoming,
        ref_tx_of: impl Fn(NodeId) -> TransportId,
        latest: impl FnOnce() -> (LinkBytesMap, i64),
        silent_since_ns: &mut BTreeMap<NodeId, i64>,
        declared: &mut BTreeSet<NodeId>,
        admin_down: &BTreeSet<NodeId>,
        now_ns: i64,
    ) {
        let probe_silent = probe_silent_peers(adjs, incoming);
        silent_since_ns.retain(|pid, _| probe_silent.contains(pid));
        for &pid in &probe_silent {
            silent_since_ns.entry(pid).or_insert(now_ns);
        }
        self.absorb(adjs, incoming, declared, latest, now_ns);
        *declared = declare_silent_peers(
            adjs,
            incoming,
            ref_tx_of,
            &probe_silent,
            &self.alive(incoming, now_ns),
            silent_since_ns,
            declared,
            admin_down,
            now_ns,
        );
    }

    /// Takes in the newest counter snapshot; `sample` is only called if a peer is followed. Its
    /// time must not be later than the moment the counters were read.
    fn absorb(
        &mut self,
        adjs: &[AdjConfig],
        incoming: &Incoming,
        declared: &BTreeSet<NodeId>,
        sample: impl FnOnce() -> (LinkBytesMap, i64),
        now_ns: i64,
    ) {
        let followed: BTreeMap<NodeId, ProbeView> = probe_views(incoming)
            .filter(|v| !declared.contains(&v.peer) && (v.silent || now_ns >= v.overdue_from_ns))
            .map(|v| (v.peer, v))
            .collect();
        self.peers.retain(|p, _| followed.contains_key(p));
        if followed.is_empty() {
            return;
        }
        let (sample, ts_ns) = sample();
        let mut iface_users: BTreeMap<String, usize> = BTreeMap::new();
        for iface in adjs.iter().flat_map(ifaces_of) {
            *iface_users.entry(iface).or_default() += 1;
        }
        for adj in adjs {
            let Some(view) = followed.get(&adj.peer_id) else {
                continue;
            };
            // A link cut after the last probe but before the next one is quiet from
            // `overdue_from_ns` on, so a peer that is not silent yet is only judged by later
            // samples. For a silent one, stray probes must not restart the count.
            if !view.silent && ts_ns < view.overdue_from_ns {
                self.peers.remove(&adj.peer_id);
                continue;
            }
            // An interface shared with another peer cannot be attributed.
            let bytes: Option<u64> = ifaces_of(adj)
                .iter()
                .filter(|i| iface_users.get(*i) == Some(&1))
                .filter_map(|i| sample.get(i).map(|c| c.rx_bytes))
                .reduce(u64::saturating_add);
            let Some(bytes) = bytes else { continue };
            let e = self.peers.entry(adj.peer_id).or_insert(PeerRx {
                bytes,
                ts_ns,
                grew_at_ns: None,
            });
            if !view.silent && e.ts_ns < view.overdue_from_ns {
                *e = PeerRx {
                    bytes,
                    ts_ns,
                    grew_at_ns: None,
                };
            } else if ts_ns > e.ts_ns {
                if bytes.saturating_sub(e.bytes) >= MIN_GROWTH_BYTES {
                    e.grew_at_ns = Some(ts_ns);
                }
                (e.bytes, e.ts_ns) = (bytes, ts_ns);
            }
        }
    }

    /// Peers whose link delivered data or a probe within the last `EVIDENCE_TTL_NS`.
    fn alive(&self, incoming: &Incoming, now_ns: i64) -> BTreeSet<NodeId> {
        let fresh = |t: i64| now_ns.saturating_sub(t) <= EVIDENCE_TTL_NS;
        probe_views(incoming)
            .filter(|v| {
                fresh(v.last_rx_ns)
                    || self
                        .peers
                        .get(&v.peer)
                        .and_then(|e| e.grew_at_ns)
                        .is_some_and(fresh)
            })
            .map(|v| v.peer)
            .collect()
    }
}

/// Peers silent on every transport they were ever heard on. A transport that never answered (say its
/// UDP port is blocked) does not show that the peer is reachable.
fn probe_silent_peers(adjs: &[AdjConfig], incoming: &Incoming) -> BTreeSet<NodeId> {
    adjs.iter()
        .filter(|adj| {
            let mut heard = adj
                .resolved_transports()
                .into_iter()
                .filter_map(|tx| incoming.get(&(adj.peer_id, tx.id)))
                .filter(|st| st.last_packet_rx_raw_ns() != 0)
                .peekable();
            heard.peek().is_some() && heard.all(|st| st.link_down)
        })
        .map(|adj| adj.peer_id)
        .collect()
}

/// One entry per peer that was heard and is probed at least every `MAX_INTERVAL_MS`.
fn probe_views(incoming: &Incoming) -> impl Iterator<Item = ProbeView> + '_ {
    let mut it = incoming.iter().peekable();
    std::iter::from_fn(move || loop {
        let &&(peer, _) = it.peek().map(|(k, _)| k)?;
        let (mut last_rx_ns, mut interval_ms, mut silent) = (0, u64::MAX, true);
        while let Some((_, st)) = it.next_if(|(&(p, _), _)| p == peer) {
            let (rx, iv, down) = view_of(st);
            if rx == 0 {
                continue; // a transport that was never heard says nothing about the others
            }
            last_rx_ns = last_rx_ns.max(rx);
            interval_ms = interval_ms.min(iv);
            silent &= down;
        }
        if interval_ms <= MAX_INTERVAL_MS {
            let overdue_from_ns = last_rx_ns.saturating_add(interval_ms as i64 * 1_300_000);
            return Some(ProbeView {
                peer,
                last_rx_ns,
                overdue_from_ns,
                silent,
            });
        }
    })
}

fn view_of(st: &IncomingEdgeStats) -> (i64, u64, bool) {
    (
        st.last_packet_rx_raw_ns(),
        st.effective_probe_interval_ms(),
        st.link_down,
    )
}

fn ifaces_of(adj: &AdjConfig) -> BTreeSet<String> {
    adj.resolved_transports()
        .into_iter()
        .map(|t| t.iface)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use veer_probe::netlink_stats::LinkCounters;

    const MS: i64 = 1_000_000;

    fn n(pid: u16) -> NodeId {
        NodeId::new(pid).unwrap()
    }

    fn adj(pid: u16, iface: &str) -> AdjConfig {
        AdjConfig {
            peer_id: n(pid),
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

    fn bytes(iface: &str, rx: i64) -> LinkBytesMap {
        let counters = LinkCounters {
            rx_bytes: rx as u64,
            ..Default::default()
        };
        BTreeMap::from([(iface.to_string(), counters)])
    }

    #[derive(Clone, Copy)]
    struct Run {
        interval: i64,
        /// Time from requesting a dump to its result.
        latency: i64,
        /// Phase of the 1 s tick.
        sec_phase: i64,
        /// Data and probes stop here (ms).
        cut: i64,
        /// Data rate in B/ms.
        rate: i64,
        until: i64,
    }

    /// Replays the daemon's schedule in 1 ms steps for one peer: probes every `interval` ms, of
    /// which `delivered(k)` arrive after k = 0 at t = 0; dumps when `next_request_ns` says so; a
    /// verdict at the silence deadline, at every 100 ms recheck and at the 1 s tick. Returns when
    /// the peer was declared down, and the number of dumps.
    fn replay(r: Run, delivered: impl Fn(i64) -> bool) -> (Option<i64>, u32) {
        let t0 = 100_000i64;
        let thr = (r.interval * 7 / 2).max(300) * MS;
        let adjs = [adj(2, "wg2")];
        let mut st = IncomingEdgeStats::new(0.3, r.interval as u64);
        let mut seq = 0u64;
        let mut hear = |st: &mut IncomingEdgeStats, t: i64| {
            seq += 1;
            st.record_probe(1, seq, (t0 + t - 30) * MS, (t0 + t) * MS, 1, 0, 0, 0);
        };
        hear(&mut st, 0);
        let mut incoming = BTreeMap::from([((n(2), TransportId::PRIMARY), st)]);
        let rx = |t: i64| 5_000_000 + r.rate * t.min(r.cut);
        let mut lv = DataLiveness::default();
        let mut sample = (bytes("wg2", rx(-600)), (t0 - 600) * MS);
        // One dump runs at a time; one more request can wait, as in `AsyncNetnsLinkStats`.
        let mut pending: Option<(i64, i64)> = None;
        let mut queued = false;
        let (mut since, mut declared) = (BTreeMap::new(), BTreeSet::new());
        let (mut recheck, mut dumps) = (None, 0);
        for t in 1..=r.until {
            let now = (t0 + t) * MS;
            if t % r.interval == 0 && t < r.cut && delivered(t / r.interval) {
                let st = incoming.get_mut(&(n(2), TransportId::PRIMARY)).unwrap();
                hear(st, t);
                if !st.link_down {
                    since.clear();
                    declared.clear();
                }
            }
            if let Some((at, stamped)) = pending.filter(|p| p.0 <= t) {
                sample = (bytes("wg2", rx(at)), (t0 + stamped) * MS);
                pending = std::mem::take(&mut queued).then_some((t + r.latency, t));
            }
            if lv
                .next_request_ns(&incoming, &declared)
                .is_some_and(|d| d <= now)
            {
                let request = || {
                    dumps += 1;
                    queued = pending.is_some();
                    pending.get_or_insert((t + r.latency, t));
                };
                lv.sample(&adjs, &incoming, &declared, || sample.clone(), request, now);
            }
            let st = incoming.get_mut(&(n(2), TransportId::PRIMARY)).unwrap();
            let sec = t % 1000 == r.sec_phase;
            if st.check_silent_timeout(now, thr) || recheck.is_some_and(|d| d <= now) || sec {
                lv.judge(
                    &adjs,
                    &incoming,
                    |_| TransportId::PRIMARY,
                    || sample.clone(),
                    &mut since,
                    &mut declared,
                    &BTreeSet::new(),
                    now,
                );
                if !declared.is_empty() {
                    return (Some(t), dumps);
                }
                recheck = (!since.is_empty()).then_some(now + 100 * MS);
            }
        }
        (None, dumps)
    }

    const BUSY: Run = Run {
        interval: 100,
        latency: 3,
        sec_phase: 0,
        cut: i64::MAX,
        rate: 100,
        until: 2_290,
    };

    #[test]
    fn live_link_is_never_declared_down_whatever_probes_get_through() {
        for interval in [50, 100, 150, 200] {
            for sec_phase in (0..1000).step_by(37) {
                for latency in [1, 30, 100] {
                    // At 50 ms, dumps this slow do not fit before the 300 ms threshold; the peer
                    // is then declared down as if there were no counters.
                    if interval == 50 && latency == 100 {
                        continue;
                    }
                    let r = Run {
                        interval,
                        latency,
                        sec_phase,
                        ..BUSY
                    };
                    assert_eq!(
                        replay(r, |_| false).0,
                        None,
                        "none, {interval}/{latency}/{sec_phase}"
                    );
                    for every in 4..8 {
                        for first in 0..every {
                            assert_eq!(
                                replay(r, |k| k % every == first).0,
                                None,
                                "1 in {every} from {first}, {interval}/{latency}/{sec_phase}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn cut_link_is_declared_at_the_silence_threshold() {
        for interval in [100, 200] {
            for sec_phase in (0..1000).step_by(97) {
                for latency in [1, 30, 100] {
                    for cut in 1..=interval {
                        let r = Run {
                            interval,
                            latency,
                            sec_phase,
                            cut,
                            ..BUSY
                        };
                        assert_eq!(
                            replay(r, |_| true).0,
                            Some(interval * 7 / 2),
                            "cut {cut}, {interval}/{latency}/{sec_phase}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn data_that_stops_later_and_idle_links_are_declared_promptly() {
        for cut in 400..1_000 {
            let at = replay(Run { cut, ..BUSY }, |_| false).0.expect("declared");
            assert!(at - cut <= 420, "cut {cut}, declared {at}");
        }
        assert_eq!(
            replay(Run { rate: 1, ..BUSY }, |_| false).0,
            Some(350),
            "keepalives only"
        );
        let (at, dumps) = replay(
            Run {
                until: 60_000,
                ..BUSY
            },
            |_| false,
        );
        let at = at.expect("probes blocked for good while data flows");
        assert!((2_350..=2_450).contains(&at), "{at}");
        assert!(dumps <= 33, "{dumps} dumps");
    }

    #[test]
    fn declared_heard_and_slow_peers_are_not_followed() {
        let st = |interval| {
            let mut st = IncomingEdgeStats::new(0.3, interval);
            st.record_probe(1, 1, 970 * MS, 1_000 * MS, 1, 0, 0, 0);
            BTreeMap::from([((n(2), TransportId::PRIMARY), st)])
        };
        let lv = DataLiveness::default();
        let none = BTreeSet::new();
        assert_eq!(lv.next_request_ns(&st(100), &none), Some(1_130 * MS));
        assert_eq!(lv.next_request_ns(&st(100), &BTreeSet::from([n(2)])), None);
        assert_eq!(lv.next_request_ns(&st(1_000), &none), None);
        let never = BTreeMap::from([(
            (n(2), TransportId::PRIMARY),
            IncomingEdgeStats::new(0.3, 100),
        )]);
        assert_eq!(lv.next_request_ns(&never, &none), None);
        assert!(lv.alive(&never, 0).is_empty());

        // A second transport that never answered must not hide that the peer is silent.
        let mut two = st(100);
        two.extend(
            never
                .into_values()
                .map(|s| ((n(2), TransportId::new(2).unwrap()), s)),
        );
        assert!(!probe_views(&two).next().unwrap().silent);
        for s in two.values_mut() {
            s.check_silent_timeout(1_400 * MS, 350 * MS);
        }
        assert!(probe_views(&two).next().unwrap().silent);
        let mut lv = DataLiveness {
            last_request_ns: 5_000 * MS,
            ..Default::default()
        };
        assert_eq!(lv.next_request_ns(&two, &none), Some(5_070 * MS));
        lv.last_request_ns = 6_000 * MS;
        assert_eq!(
            lv.next_request_ns(&two, &none),
            None,
            "sampling ends for a peer long gone"
        );
    }

    #[test]
    fn a_transport_that_never_answered_does_not_keep_a_silent_peer_up() {
        let tx2 = TransportId::new(2).unwrap();
        let second = veer_common::TransportConfig {
            id: tx2,
            name: "second".to_string(),
            iface: "gre2".to_string(),
            local_addr: Ipv4Addr::new(10, 99, 2, 1),
            remote_addr: Ipv4Addr::new(10, 99, 2, 2),
            remote_port: 52010,
            configured_mtu: 1420,
            local_addr6: None,
            remote_addr6: None,
            underlay: veer_common::UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            capacity_mbps: None,
            wg_public_key: None,
            peer_nat_role: None,
        };
        let a = AdjConfig {
            transports: vec![second],
            ..adj(2, "wg2")
        };
        assert_eq!(a.resolved_transports().len(), 2);
        let adjs = [a];
        // Probed since 1 s; heard until then on the transports in `heard`, which time out at
        // 1.35 s if they are in `lost`. Returns whether the peer is declared down then.
        let verdict = |heard: &[TransportId], lost: &[TransportId]| {
            let mut incoming = Incoming::new();
            for id in [TransportId::PRIMARY, tx2] {
                let mut st = IncomingEdgeStats::new(0.3, 100);
                if heard.contains(&id) {
                    st.record_probe(1, 1, 970 * MS, 1_000 * MS, 1, 0, 0, 0);
                }
                if lost.contains(&id) {
                    st.check_silent_timeout(1_350 * MS, 350 * MS);
                }
                incoming.insert((n(2), id), st);
            }
            let (mut since, mut declared) = (BTreeMap::new(), BTreeSet::new());
            DataLiveness::default().judge(
                &adjs,
                &incoming,
                |_| TransportId::PRIMARY,
                || (bytes("wg2", 0), 0),
                &mut since,
                &mut declared,
                &BTreeSet::new(),
                1_350 * MS,
            );
            assert_eq!(since.contains_key(&n(2)), declared.contains(&n(2)));
            !declared.is_empty()
        };
        let (one, both) = ([TransportId::PRIMARY], [TransportId::PRIMARY, tx2]);
        assert!(verdict(&one, &both), "primary silent, second never heard");
        assert!(verdict(&[tx2], &both), "second silent, primary never heard");
        assert!(verdict(&both, &both), "both silent");
        assert!(!verdict(&both, &one), "second still heard");
        assert!(
            !verdict(&[], &both),
            "never heard at all: not silent, as before"
        );
    }

    #[test]
    fn unattributable_or_missing_counters_are_no_evidence() {
        for (adjs, iface) in [
            (vec![adj(2, "gre"), adj(3, "gre")], "gre"), // shared between two peers
            (vec![adj(2, "wg2")], "other"),
        ] {
            let mut incoming = Incoming::new();
            for pid in [2, 3] {
                let mut st = IncomingEdgeStats::new(0.3, 100);
                st.record_probe(1, 1, 970 * MS, 1_000 * MS, 1, 0, 0, 0);
                incoming.insert((n(pid), TransportId::PRIMARY), st);
            }
            let mut lv = DataLiveness::default();
            for k in 2..20 {
                let t = (1_000 + 100 * k) * MS;
                lv.absorb(
                    &adjs,
                    &incoming,
                    &BTreeSet::new(),
                    || (bytes(iface, 100_000 * k), t),
                    t,
                );
                assert!(k < 3 || lv.alive(&incoming, t).is_empty(), "{iface}");
            }
        }
    }
}
