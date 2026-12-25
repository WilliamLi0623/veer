// SPDX-License-Identifier: MIT OR Apache-2.0
//! Probe cadence rules shared by the daemon and the clock harness, so that what the harness
//! measures is what the daemon runs.

use crate::netlink_stats::{LinkBytesMap, LinkCounters};
use crate::stats::AdaptiveProbeLadder;
use std::collections::{BTreeMap, BTreeSet};
use veer_common::{AdjConfig, NodeId};

/// Silent-probe timeout threshold in nanoseconds: 3 full missed intervals plus a half-interval
/// arrival-jitter margin (minimum 300 ms), so 2 consecutive random packet drops at 100 ms probe
/// cadence never trigger spurious LINK_DOWN urgent LSA storms.
#[inline]
pub fn compute_probe_silent_thr_ns(probe_interval_ms: u64) -> i64 {
    let ms = probe_interval_ms
        .saturating_mul(3)
        .saturating_add(probe_interval_ms / 2)
        .max(300);
    ms.saturating_mul(1_000_000) as i64
}

/// Moves one transport's ladder forward by one probe tick. Loss or a down link restarts the
/// post-recovery hold; otherwise the pin conditions and the cap decide. While the peer's link is
/// `carrying` data the result is then held at the base cadence, whatever the cap allows.
pub fn step_ladder(
    ladder: &mut AdaptiveProbeLadder,
    now_ms: u64,
    peer_adaptive: bool,
    loss_or_down: bool,
    pinned: bool,
    cap_k: u8,
    carrying: bool,
) {
    if loss_or_down {
        ladder.pin_after_recovery(now_ms);
    } else {
        ladder.update_with_max_k(now_ms, peer_adaptive, pinned, cap_k);
    }
    if carrying {
        ladder.hold_at_base(now_ms);
    }
}

/// Holds every ladder at the base cadence when `boot_epoch` is not the one in `seen_epoch`, and
/// remembers it. A `v0.6.0` to `v0.8.0` receiver takes a higher epoch for a restart and expects the
/// base interval again, however far this side had stretched. Call it before the ladders decide
/// what to send.
pub fn hold_on_new_epoch<'a>(
    ladders: impl IntoIterator<Item = &'a mut AdaptiveProbeLadder>,
    seen_epoch: &mut u64,
    boot_epoch: u64,
    now_ms: u64,
) {
    if *seen_epoch == boot_epoch {
        return;
    }
    *seen_epoch = boot_epoch;
    for ladder in ladders {
        ladder.hold_at_base(now_ms);
    }
}

/// Shortest span a traffic window is judged over. Samples that come sooner accumulate.
const CARRY_MIN_WINDOW_NS: i64 = 900_000_000;
/// A longer span says too little about what the link carries now, so it is not judged.
const CARRY_MAX_WINDOW_NS: i64 = 5_000_000_000;
/// Two bulk windows this close together mean the link carries data; a lone burst does not.
const CARRY_CONFIRM_NS: i64 = 10_000_000_000;
/// How long a link counts as carrying after its last bulk window.
const CARRY_HOLD_NS: i64 = 30_000_000_000;
/// Bytes of each packet that are not counted as data. Probes and S-BFD stay below this, so
/// however many there are they add nothing.
const CARRY_SMALL_PACKET_BYTES: u64 = 256;
/// Rate of bytes beyond [`CARRY_SMALL_PACKET_BYTES`] per packet that makes a window bulk. Flooding
/// stays well below it.
const CARRY_EXCESS_BYTES_PER_S: u64 = 16 * 1024;
/// Total rate that makes a window bulk however small its packets are.
const CARRY_TOTAL_BYTES_PER_S: u64 = 256 * 1024;

/// The interfaces whose counters can be attributed to one peer: those of its transports that no
/// other adjacency uses. A peer with only shared interfaces is left out.
pub fn carry_ifaces(adjs: &[AdjConfig]) -> BTreeMap<NodeId, Vec<String>> {
    let per_adj: Vec<(NodeId, BTreeSet<String>)> = adjs
        .iter()
        .map(|adj| {
            let ifaces = adj.resolved_transports().into_iter().map(|t| t.iface);
            (adj.peer_id, ifaces.collect())
        })
        .collect();
    let mut users: BTreeMap<&str, usize> = BTreeMap::new();
    for iface in per_adj.iter().flat_map(|(_, ifaces)| ifaces) {
        *users.entry(iface).or_default() += 1;
    }
    per_adj
        .iter()
        .filter_map(|(peer, ifaces)| {
            let own: Vec<String> = ifaces
                .iter()
                .filter(|i| users.get(i.as_str()) == Some(&1))
                .cloned()
                .collect();
            (!own.is_empty()).then_some((*peer, own))
        })
        .collect()
}

#[derive(Debug)]
struct CarryIface {
    name: String,
    /// Its counters when the window being collected started, if it existed then.
    start: Option<LinkCounters>,
}

#[derive(Debug, Default)]
struct PeerCarry {
    ifaces: Vec<CarryIface>,
    /// When the window being collected started; `None` while none of `ifaces` exists.
    start_ns: Option<i64>,
    last_bulk_ns: Option<i64>,
    busy_until_ns: i64,
}

impl PeerCarry {
    /// The traffic since the window started, summed over the interfaces that can be compared. One
    /// that appeared, vanished or has any counter gone backwards (it was recreated) is left out
    /// whole, so bytes are never counted without their packets; `None` if that leaves none. Each
    /// interface is compared only with itself, so a restart of one cannot cancel what another
    /// carried. The deltas are then added up, so small packets on one interface still count
    /// against the other's bytes beyond 256 B per packet, as they would on a single interface.
    fn window_traffic(&self, sample: &LinkBytesMap) -> Option<LinkCounters> {
        self.ifaces
            .iter()
            .filter_map(|iface| {
                let (was, now) = (iface.start?, sample.get(&iface.name)?);
                Some(LinkCounters {
                    rx_bytes: now.rx_bytes.checked_sub(was.rx_bytes)?,
                    tx_bytes: now.tx_bytes.checked_sub(was.tx_bytes)?,
                    rx_packets: now.rx_packets.checked_sub(was.rx_packets)?,
                    tx_packets: now.tx_packets.checked_sub(was.tx_packets)?,
                })
            })
            .reduce(|sum, one| LinkCounters {
                rx_bytes: sum.rx_bytes.saturating_add(one.rx_bytes),
                tx_bytes: sum.tx_bytes.saturating_add(one.tx_bytes),
                rx_packets: sum.rx_packets.saturating_add(one.rx_packets),
                tx_packets: sum.tx_packets.saturating_add(one.tx_packets),
            })
    }

    /// Starts the next window at `sample`.
    fn restart(&mut self, sample: &LinkBytesMap, ts_ns: i64) {
        self.start_ns = None;
        for iface in &mut self.ifaces {
            iface.start = sample.get(&iface.name).copied();
            if iface.start.is_some() {
                self.start_ns = Some(ts_ns);
            }
        }
    }
}

/// Which peers' links are carrying bulk data, judged from their interface counters.
#[derive(Debug)]
pub struct CarryMap {
    peers: BTreeMap<NodeId, PeerCarry>,
}

impl CarryMap {
    pub fn new(ifaces: BTreeMap<NodeId, Vec<String>>) -> Self {
        let peers = ifaces
            .into_iter()
            .map(|(peer, ifaces)| {
                let carry = PeerCarry {
                    ifaces: ifaces
                        .into_iter()
                        .map(|name| CarryIface { name, start: None })
                        .collect(),
                    ..PeerCarry::default()
                };
                (peer, carry)
            })
            .collect();
        Self { peers }
    }

    /// Takes one counter snapshot, read at monotonic time `ts_ns`. Passing the same snapshot
    /// again changes nothing.
    pub fn observe(&mut self, sample: &LinkBytesMap, ts_ns: i64) {
        for peer in self.peers.values_mut() {
            // No window to judge when none was running, when no interface can be compared, or
            // when it has run too long to say what the link carries now. Nothing is known across
            // such a break, so a bulk window before it no longer counts toward the two that
            // confirm.
            let window = peer
                .start_ns
                .zip(peer.window_traffic(sample))
                .map(|(start_ns, traffic)| (ts_ns.saturating_sub(start_ns), traffic))
                .filter(|&(dt_ns, _)| dt_ns <= CARRY_MAX_WINDOW_NS);
            let Some((dt_ns, traffic)) = window else {
                peer.last_bulk_ns = None;
                peer.restart(sample, ts_ns);
                continue;
            };
            if dt_ns < CARRY_MIN_WINDOW_NS {
                continue;
            }
            peer.restart(sample, ts_ns);
            let bulk = is_bulk(traffic.rx_bytes, traffic.rx_packets, dt_ns)
                || is_bulk(traffic.tx_bytes, traffic.tx_packets, dt_ns);
            if !bulk {
                continue;
            }
            let confirmed = peer
                .last_bulk_ns
                .is_some_and(|last| ts_ns.saturating_sub(last) <= CARRY_CONFIRM_NS);
            if confirmed || ts_ns < peer.busy_until_ns {
                peer.busy_until_ns = ts_ns.saturating_add(CARRY_HOLD_NS);
            }
            peer.last_bulk_ns = Some(ts_ns);
        }
    }

    pub fn busy(&self, peer: NodeId, now_ns: i64) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| now_ns < p.busy_until_ns)
    }
}

/// Whether one direction's traffic over `dt_ns` is bulk data.
fn is_bulk(bytes: u64, packets: u64, dt_ns: i64) -> bool {
    let excess = bytes.saturating_sub(packets.saturating_mul(CARRY_SMALL_PACKET_BYTES));
    let at_least = |count: u64, per_s: u64| {
        u128::from(count) * 1_000_000_000 >= u128::from(per_s) * dt_ns as u128
    };
    at_least(excess, CARRY_EXCESS_BYTES_PER_S) || at_least(bytes, CARRY_TOTAL_BYTES_PER_S)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_threshold_is_three_and_a_half_intervals_with_a_floor() {
        for (interval_ms, thr_ms) in [(50, 300), (100, 350), (200, 700), (400, 1400), (800, 2800)] {
            assert_eq!(compute_probe_silent_thr_ns(interval_ms), thr_ms * 1_000_000);
        }
    }

    #[test]
    fn step_ladder_pins_after_loss_and_otherwise_climbs_up_to_the_cap() {
        let mut ladder = AdaptiveProbeLadder::new(100);
        step_ladder(&mut ladder, 1_000, true, false, false, 1, false);
        step_ladder(&mut ladder, 61_000, true, false, false, 1, false);
        step_ladder(&mut ladder, 600_000, true, false, false, 1, false);
        assert_eq!(ladder.k(), 1);

        // Loss pins for 60 s even though no other pin condition holds.
        step_ladder(&mut ladder, 601_000, true, true, false, 3, false);
        assert_eq!(ladder.k(), 0);
        step_ladder(&mut ladder, 660_000, true, false, false, 3, false);
        assert_eq!(ladder.k(), 0);

        // A plain pin, or a peer without the capability, only holds while it lasts.
        let mut ladder = AdaptiveProbeLadder::new(100);
        step_ladder(&mut ladder, 1_000, true, false, false, 3, false);
        step_ladder(&mut ladder, 61_000, true, false, false, 3, false);
        step_ladder(&mut ladder, 62_000, true, false, true, 3, false);
        assert_eq!(ladder.k(), 0);
        step_ladder(&mut ladder, 122_000, false, false, false, 3, false);
        assert_eq!(ladder.k(), 0);
        // Long enough past the pin to climb, had the missing capability not been passed on.
        step_ladder(&mut ladder, 300_000, false, false, false, 3, false);
        assert_eq!(ladder.k(), 0);
    }

    #[test]
    fn a_raised_boot_epoch_holds_every_ladder_at_the_base_cadence_once() {
        let mut stretched = AdaptiveProbeLadder::new(100);
        for now_ms in [1_000, 61_000, 181_000] {
            stretched.update(now_ms, true, false);
        }
        assert_eq!(stretched.k(), 2);
        let mut recovering = AdaptiveProbeLadder::new(100);
        recovering.pin_after_recovery(180_000);
        let mut ladders = [stretched, recovering];
        let mut seen = 7;

        hold_on_new_epoch(&mut ladders, &mut seen, 7, 190_000);
        assert_eq!((ladders[0].k(), seen), (2, 7), "same epoch");

        hold_on_new_epoch(&mut ladders, &mut seen, 9, 190_000);
        assert_eq!((ladders[0].k(), seen), (0, 9));
        assert!(ladders[0].should_send(190_000) && ladders[0].should_send(190_100));

        // It is no pin: the recovery hold ends when it would have, and counts as one flap.
        ladders[1].update(239_999, true, false);
        assert_eq!(ladders[1].pin_flaps(), 0);
        ladders[1].update(240_000, true, false);
        assert_eq!(ladders[1].pin_flaps(), 1);

        // Once per raise: the other ladder climbs from the hold as usual.
        hold_on_new_epoch(&mut ladders, &mut seen, 9, 240_000);
        ladders[0].update(250_000, true, false);
        assert_eq!(ladders[0].k(), 1);
    }

    const SEC: i64 = 1_000_000_000;

    fn node(id: u16) -> NodeId {
        NodeId::new(id).unwrap()
    }

    /// Feeds a `CarryMap` for peer 2 from synthetic counters, one sample at a time.
    struct Feed {
        map: CarryMap,
        counters: LinkBytesMap,
        ts_ns: i64,
    }

    impl Feed {
        fn new(ifaces: &[&str]) -> Self {
            let ifaces: Vec<String> = ifaces.iter().map(|i| i.to_string()).collect();
            let counters = ifaces
                .iter()
                .map(|i| (i.clone(), LinkCounters::default()))
                .collect();
            let mut feed = Self {
                map: CarryMap::new(BTreeMap::from([(node(2), ifaces)])),
                counters,
                ts_ns: SEC,
            };
            feed.map.observe(&feed.counters, feed.ts_ns);
            feed
        }

        fn add(&mut self, iface: &str, rx: (u64, u64), tx: (u64, u64)) {
            let c = self.counters.get_mut(iface).unwrap();
            c.rx_packets += rx.0;
            c.rx_bytes += rx.0 * rx.1;
            c.tx_packets += tx.0;
            c.tx_bytes += tx.0 * tx.1;
        }

        fn sample_after(&mut self, ns: i64) {
            self.ts_ns += ns;
            self.map.observe(&self.counters, self.ts_ns);
        }

        /// The interface is deleted and created again: its counters start over from zero.
        fn recreate(&mut self, iface: &str) {
            self.counters.insert(iface.into(), LinkCounters::default());
        }

        /// One second with `rx` and `tx` as (packets, bytes per packet) on `wg0`.
        fn second(&mut self, rx: (u64, u64), tx: (u64, u64)) {
            self.add("wg0", rx, tx);
            self.sample_after(SEC);
        }

        fn busy(&self) -> bool {
            self.map.busy(node(2), self.ts_ns)
        }

        fn busy_at(&self, ns: i64) -> bool {
            self.map.busy(node(2), ns)
        }
    }

    const NONE: (u64, u64) = (0, 0);
    const BULK: (u64, u64) = (100, 1420);

    #[test]
    fn control_traffic_and_voice_never_count_as_carrying() {
        // Probes, seventeen S-BFD sessions and an 8 KB flooding burst every 30 s.
        let mut feed = Feed::new(&["wg0"]);
        for s in 0..120u64 {
            let burst = if s % 30 == 0 { (7, 1200) } else { NONE };
            for load in [(10, 176), (80, 188), burst] {
                feed.add("wg0", load, load);
            }
            feed.sample_after(SEC);
            assert!(!feed.busy(), "control traffic at {s} s");
        }
        let mut feed = Feed::new(&["wg0"]);
        for _ in 0..60 {
            feed.second((50, 240), (50, 240));
            assert!(!feed.busy(), "voice call");
        }
        // One large burst is not confirmed by a second window.
        let mut feed = Feed::new(&["wg0"]);
        feed.second((500, 1200), NONE);
        for _ in 0..30 {
            feed.second(NONE, NONE);
            assert!(!feed.busy(), "isolated burst");
        }
    }

    #[test]
    fn bulk_data_in_either_direction_counts_from_the_second_window() {
        for (rx, tx) in [
            (BULK, NONE),
            (NONE, BULK),
            ((1500, 200), NONE),
            (NONE, (1500, 200)),
        ] {
            let mut feed = Feed::new(&["wg0"]);
            feed.second(rx, tx);
            assert!(!feed.busy(), "one window is not enough: {rx:?} {tx:?}");
            feed.second(rx, tx);
            assert!(feed.busy(), "second window: {rx:?} {tx:?}");
        }
    }

    #[test]
    fn two_bursts_within_ten_seconds_count_and_two_far_apart_do_not() {
        for (quiet_s, carries) in [(8, true), (10, false)] {
            let mut feed = Feed::new(&["wg0"]);
            feed.second(BULK, NONE);
            for _ in 0..quiet_s {
                feed.second(NONE, NONE);
            }
            feed.second(BULK, NONE);
            // The two bulk windows end `quiet_s + 1` seconds apart.
            assert_eq!(feed.busy(), carries, "bursts {quiet_s} s of quiet apart");
        }
    }

    #[test]
    fn carrying_ends_thirty_seconds_after_the_last_bulk_window() {
        let mut feed = Feed::new(&["wg0"]);
        for _ in 0..5 {
            feed.second(BULK, NONE);
        }
        let last = feed.ts_ns;
        assert!(feed.busy_at(last + 30 * SEC - 1));
        assert!(!feed.busy_at(last + 30 * SEC));

        // A single bulk window while the link still counts as carrying extends it.
        for _ in 0..15 {
            feed.second(NONE, NONE);
        }
        feed.second(BULK, NONE);
        assert!(feed.busy_at(feed.ts_ns + 30 * SEC - 1));
    }

    #[test]
    fn a_reset_a_missing_interface_and_a_long_gap_prove_nothing() {
        // Counters that went backwards.
        let mut feed = Feed::new(&["wg0"]);
        feed.second((1_000, 1420), (1_000, 1420));
        for _ in 0..3 {
            feed.counters.insert("wg0".into(), LinkCounters::default());
            feed.sample_after(SEC);
            assert!(!feed.busy());
        }

        // The interface disappears between bulk seconds.
        let mut feed = Feed::new(&["wg0"]);
        for _ in 0..3 {
            let saved = feed.counters.remove("wg0").unwrap();
            feed.sample_after(SEC);
            feed.counters.insert("wg0".into(), saved);
            feed.add("wg0", (100_000, 1420), NONE);
            feed.sample_after(SEC);
            assert!(!feed.busy(), "the first sample after a gap only restarts");
            // Had that sample counted as a window, this one would confirm it.
            feed.second(BULK, NONE);
            assert!(!feed.busy(), "the sample after the gap was counted");
        }

        // Samples more than 5 s apart, however much they carried.
        let mut feed = Feed::new(&["wg0"]);
        for _ in 0..3 {
            feed.add("wg0", (100_000, 1420), NONE);
            feed.sample_after(6 * SEC);
            assert!(!feed.busy());
        }
    }

    #[test]
    fn a_bulk_window_before_a_break_does_not_confirm_one_after_it() {
        type Break = fn(&mut Feed);
        let breaks: [(&str, Break); 3] = [
            ("a gap over 5 s", |feed| feed.sample_after(6 * SEC)),
            ("the interface gone and back", |feed| {
                let saved = feed.counters.remove("wg0").unwrap();
                feed.sample_after(SEC);
                feed.counters.insert("wg0".into(), saved);
                feed.sample_after(SEC);
            }),
            ("the interface recreated", |feed| {
                feed.recreate("wg0");
                feed.sample_after(SEC);
            }),
        ];
        for (what, interrupt) in breaks {
            let mut feed = Feed::new(&["wg0"]);
            feed.second(BULK, NONE);
            interrupt(&mut feed);
            // Well within the 10 s that two bulk windows may lie apart.
            feed.second(BULK, NONE);
            assert!(!feed.busy(), "confirmed across {what}");
            feed.second(BULK, NONE);
            assert!(feed.busy(), "two windows after {what}");
        }
    }

    #[test]
    fn samples_closer_than_a_window_accumulate() {
        let mut feed = Feed::new(&["wg0"]);
        // 70 ms apart: two windows of 980 ms each.
        for _ in 0..28 {
            feed.add("wg0", (7, 1420), NONE);
            feed.sample_after(70_000_000);
        }
        assert!(feed.busy());
    }

    #[test]
    fn a_peer_with_two_transports_is_judged_on_their_sum() {
        // Each interface alone stays under the threshold.
        let mut feed = Feed::new(&["wg0", "wg1"]);
        for _ in 0..3 {
            feed.add("wg0", (10, 1420), NONE);
            feed.add("wg1", (10, 1420), NONE);
            feed.sample_after(SEC);
        }
        assert!(feed.busy());
        let mut alone = Feed::new(&["wg0"]);
        for _ in 0..3 {
            alone.second((10, 1420), NONE);
        }
        assert!(!alone.busy());
    }

    #[test]
    fn an_interface_that_goes_or_returns_does_not_stop_or_fake_the_judgement() {
        // A backup transport is removed and data carries on over the other one.
        let mut feed = Feed::new(&["wg0", "wg1"]);
        feed.counters.remove("wg1");
        for s in 0..3 {
            feed.second(BULK, NONE);
            assert_eq!(feed.busy(), s >= 1, "at {s} s");
        }

        // An interface that returns brings its old counts, which are not one window's traffic.
        let mut feed = Feed::new(&["wg0", "wg1"]);
        feed.counters.remove("wg1");
        feed.sample_after(SEC);
        let old = LinkCounters {
            rx_bytes: 1 << 30,
            ..LinkCounters::default()
        };
        feed.counters.insert("wg1".into(), old);
        feed.sample_after(SEC);
        assert!(!feed.busy());
        // Had the old totals counted as a window, this one would confirm it.
        feed.second(BULK, NONE);
        assert!(
            !feed.busy(),
            "the returning interface's totals were counted"
        );
    }

    #[test]
    fn a_recreated_interface_does_not_turn_small_packets_into_bulk() {
        let mut feed = Feed::new(&["wg0", "wg1"]);
        for round in 0..3 {
            // wg1 builds up 100 KB in small packets and is then recreated while wg0 takes 900 small
            // packets. Summed before subtracting, 80 KB would be left over with no packet.
            feed.add("wg1", (1_000, 100), NONE);
            feed.sample_after(SEC);
            feed.recreate("wg1");
            feed.add("wg0", (900, 200), NONE);
            feed.sample_after(SEC);
            assert!(!feed.busy(), "round {round}");
        }
    }

    #[test]
    fn bulk_data_is_still_seen_after_another_interface_is_recreated() {
        let mut feed = Feed::new(&["wg0", "wg1"]);
        // wg1 has large totals; the long gap keeps them out of any window.
        feed.add("wg1", (1_000_000, 1420), NONE);
        feed.sample_after(6 * SEC);
        feed.recreate("wg1");
        for s in 0..3 {
            feed.second(BULK, NONE);
            assert_eq!(feed.busy(), s >= 1, "at {s} s");
        }
    }

    #[test]
    fn an_interface_in_a_restart_loop_does_not_hide_data_on_another() {
        type Flap = fn(&mut Feed, u32);
        let flaps: [(&str, Flap); 2] = [
            ("gone and back", |feed, s| {
                if s % 2 == 0 {
                    feed.counters.remove("wg1");
                } else {
                    feed.recreate("wg1");
                }
            }),
            ("recreated", |feed, s| {
                if s % 2 == 0 {
                    feed.recreate("wg1");
                } else {
                    feed.add("wg1", (3, 148), (3, 148));
                }
            }),
        ];
        for (what, flap) in flaps {
            let mut feed = Feed::new(&["wg0", "wg1"]);
            feed.add("wg1", (3, 148), (3, 148));
            feed.sample_after(SEC);
            for s in 0..10 {
                flap(&mut feed, s);
                feed.second(BULK, NONE);
                assert_eq!(feed.busy(), s >= 1, "wg1 {what}, at {s} s");
            }
        }
    }

    #[test]
    fn an_interface_in_a_restart_loop_does_not_turn_small_packets_into_bulk() {
        // wg1 goes away, returns with large old totals and is then recreated, over and over.
        let mut feed = Feed::new(&["wg0", "wg1"]);
        let old = LinkCounters {
            rx_bytes: 10_000 * 188,
            tx_bytes: 10_000 * 188,
            rx_packets: 10_000,
            tx_packets: 10_000,
        };
        for s in 0..60 {
            match s % 3 {
                0 => {
                    feed.counters.remove("wg1");
                }
                1 => {
                    feed.counters.insert("wg1".into(), old);
                }
                _ => {
                    feed.recreate("wg1");
                    feed.add("wg1", (80, 188), (80, 188));
                }
            }
            feed.second((80, 188), (80, 188));
            assert!(!feed.busy(), "at {s} s");
        }

        // Recreated with fewer packets and more bytes than before, then the reverse. Keeping
        // only the counters that went forward would count bytes without their packets.
        let mut feed = Feed::new(&["wg0", "wg1"]);
        for round in 0..3 {
            for load in [(1_000, 100), (100, 1420)] {
                feed.recreate("wg1");
                feed.add("wg1", load, NONE);
                feed.sample_after(SEC);
                assert!(!feed.busy(), "round {round}");
            }
        }
    }

    #[test]
    fn any_number_of_interfaces_can_be_judged() {
        let names: Vec<String> = (0..40).map(|i| format!("wg{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut feed = Feed::new(&names);
        for _ in 0..2 {
            feed.add("wg39", BULK, NONE);
            feed.sample_after(SEC);
        }
        assert!(feed.busy());
    }

    #[test]
    fn only_interfaces_of_a_single_adjacency_are_attributed() {
        let adj = |peer: u16, iface: &str, extra: Option<&str>| -> AdjConfig {
            let transports = extra
                .map(|iface| {
                    serde_json::json!([{
                        "id": 2, "name": "v6", "iface": iface,
                        "local_addr": "10.0.0.1", "remote_addr": "10.0.0.2",
                        "remote_port": 52010, "configured_mtu": 1420,
                    }])
                })
                .unwrap_or_else(|| serde_json::json!([]));
            serde_json::from_value(serde_json::json!({
                "peer_id": peer, "peer_name": "p", "iface": iface,
                "local_addr": "10.0.0.1", "remote_addr": "10.0.0.2",
                "remote_port": 52010, "configured_mtu": 1420, "capacity_mbps": 1000.0,
                "transports": transports,
            }))
            .unwrap()
        };
        let got = carry_ifaces(&[
            adj(2, "wg2", Some("wg-shared")),
            adj(3, "wg-shared", None),
            adj(4, "wg4", Some("wg4")),
        ]);
        assert_eq!(
            got,
            BTreeMap::from([
                (node(2), vec!["wg2".to_string()]),
                (node(4), vec!["wg4".to_string()]),
            ])
        );
    }

    #[test]
    fn holding_the_base_cadence_never_lengthens_it() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut chance = move |per_mille: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % 1000 < per_mille
        };
        for cap_k in 0..=3u8 {
            let mut plain = AdaptiveProbeLadder::new(100);
            let mut held = AdaptiveProbeLadder::new(100);
            let (mut loss, mut pinned, mut carrying) = (false, false, false);
            let mut now_ms = 0;
            let mut shorter = 0u32;
            for _ in 0..200_000 {
                now_ms += 1_000;
                loss ^= chance(if loss { 300 } else { 1 });
                pinned ^= chance(if pinned { 100 } else { 1 });
                carrying ^= chance(if carrying { 5 } else { 2 });
                step_ladder(&mut plain, now_ms, true, loss, pinned, cap_k, false);
                step_ladder(&mut held, now_ms, true, loss, pinned, cap_k, carrying);
                assert!(held.k() <= plain.k(), "at {now_ms} ms, cap {cap_k}");
                assert!(!carrying || held.k() == 0);
                assert_eq!(held.pin_flaps_total(), plain.pin_flaps_total());
                shorter += u32::from(held.k() < plain.k());
            }
            assert!(
                cap_k == 0 || shorter > 0,
                "the trace never exercised the hold"
            );
        }
    }
}
