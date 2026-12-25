// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dataplane_sync::peer_nexthop_id;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::rc::Rc;
use std::sync::Arc;
use veer_common::{
    encode_edge_attr_with_key, encode_flex_algo_with_key, AgentConfig, EdgeAttrEntry,
    EdgeAttrPacket, EdgeFlexMeta, EdgeKey, FlexAlgoAdvert, FlexAlgoDef, FlexAlgoPacket,
    FlexMetricKind, FloodDb, NodeId, TransportId, TransportMode, UaAlloc, UaTable,
    LSA_CAP_FLEX_ALGO, LSA_FLAG_LINK_DOWN,
};
use veer_cspf::{
    compute_flex_algo_table_for_node_with_mode, compute_tilfa_repairs_for_plr, FlexAlgoTable,
    FlexGraphInput, RepairSegment, RepairStatus, TiLfaRepair,
};
use veer_dataplane::{
    encode_tilfa_repair_carrier_with_ua, flex_adj_func, flex_func_48, flex_node_locator_48,
    flex_sid_64, format_v6_block_32, DesiredV6Route, EncapSpecV6, NetnsRouteProgrammer,
    ObservedV6Route, RepairHop, RouteActionV6, RouteKeyV6, Seg6LocalSpec,
};
use veer_probe::gauge::DirectedObservation;
use veer_probe::lsa::LsaDb;
use veer_probe::stats::IncomingEdgeStats;

const DELAY_QUANT_STEP_US: i32 = 500; // 0.5 ms
/// Wider than half a step: at half a step the guard is implied by rounding, and a delay sitting on
/// a bucket edge would flip on every sample.
const DELAY_QUANT_HYST_US: i32 = 375; // 0.375 ms
const FLEX_ADVERT_REFRESH_S: u64 = 15;
const EDGE_ATTR_REFRESH_S: u64 = 30;
/// Floor between early re-originations. Each one doubles the gap, up to `EDGE_ATTR_REFRESH_S`.
const FLEX_REORIGINATE_MIN_S: u64 = 5;
/// The gap falls back to the floor only after this long without an early re-origination, so no
/// request period sustains more than one per `EDGE_ATTR_REFRESH_S` once a burst of four is spent.
const FLEX_REORIGINATE_QUIET_S: u64 = 3 * EDGE_ATTR_REFRESH_S;
/// One repeat of each early re-origination, covering a lost frame.
const FLEX_REORIGINATE_FOLLOWUP_S: u64 = 3;
/// How long after startup installed Flex state is kept while it is re-learned. Peers on older
/// releases re-send `EdgeAttr` only on their refresh, so it must cover one full period.
pub(crate) const FLEX_RESTART_GRACE_S: u64 = EDGE_ATTR_REFRESH_S + 5;
const RTN_UNICAST: u8 = 1;
const EXTRA_TILFA_HEADROOM_B: u32 = 64; // Matches Linux seg6 encap.red single-SID headroom

/// Carrier encoder shared by the repair counts and the PLR routes: returns the neighbor to steer
/// to and the carrier, `None` when a plain route suffices.
fn encode_protected_repair(
    fa: &FlexAlgoDef,
    service_func: u16,
    me: NodeId,
    first_hop: NodeId,
    dst: NodeId,
    rep: &TiLfaRepair,
    ua_table: Option<&UaTable>,
) -> Result<(NodeId, Option<Ipv6Addr>), String> {
    // A leading local AdjSid is steered directly via adj(next), never encapsulated to our own uN.
    let (steer_nh, segments) = match rep.segments.first() {
        Some(RepairSegment::AdjSid(u, next)) if *u == me => (*next, &rep.segments[1..]),
        _ => (first_hop, rep.segments.as_slice()),
    };
    if segments.is_empty() || matches!(segments, [RepairSegment::NodeSid(n)] if *n == dst) {
        return Ok((steer_nh, None));
    }
    let hops: Vec<RepairHop> = segments
        .iter()
        .map(|s| match *s {
            RepairSegment::NodeSid(n) => RepairHop::Node(n),
            RepairSegment::AdjSid(u, v) => RepairHop::Adj(u, v),
        })
        .collect();
    let encode_ua = if fa.ua_alloc == Some(UaAlloc::LocalIndex) {
        // Without a table the encoder would alias through `flex_adj_func`.
        Some(ua_table.ok_or("local-index uA algo has no UaTable")?)
    } else {
        None
    };
    encode_tilfa_repair_carrier_with_ua(&fa.ula_prefix, &hops, dst, Some(service_func), encode_ua)
        .map(|carrier| (steer_nh, Some(carrier)))
}

/// The node sets [`flex_link_view`] chooses from. They share one type, so they are named.
pub(crate) struct FlexLinkSets<'a> {
    /// Peers whose probes are silent here.
    pub silent_down: &'a BTreeSet<NodeId>,
    /// The subset of `silent_down` originated as `LINK_DOWN`.
    pub advertised_silent: &'a BTreeSet<NodeId>,
    pub hard_down: &'a BTreeSet<NodeId>,
    /// The local down set: `hard_down` and `silent_down`.
    pub all_down: &'a BTreeSet<NodeId>,
}

/// The down set and observations the Flex-Algo recompute runs on: the view this node has
/// advertised, not its local one. Flex routes are hop by hop, so dropping a probe-silent peer whose
/// `LINK_DOWN` is withheld (see `update_advertised_silent`) can loop traffic with a neighbor that
/// still uses the link. A hard-down peer stays down.
pub(crate) fn flex_link_view<'a>(
    me: NodeId,
    sets: FlexLinkSets<'a>,
    observations: &'a BTreeMap<EdgeKey, DirectedObservation>,
) -> (
    Cow<'a, BTreeSet<NodeId>>,
    Cow<'a, BTreeMap<EdgeKey, DirectedObservation>>,
) {
    let mut down = Cow::Borrowed(sets.all_down);
    let mut obs = Cow::Borrowed(observations);
    for &peer in sets.silent_down.difference(sets.advertised_silent) {
        if sets.hard_down.contains(&peer) {
            continue;
        }
        down.to_mut().remove(&peer);
        if let Some(o) = obs.to_mut().get_mut(&EdgeKey::new(peer, me)) {
            o.link_down = false;
        }
    }
    (down, obs)
}

/// What the last `sec_tick` planned Flex routes from, kept so that a locally detected neighbor
/// loss can be planned at once.
pub(crate) struct FlexTickInputs {
    pub observations: Arc<BTreeMap<EdgeKey, DirectedObservation>>,
    pub indep_rtts: Arc<BTreeMap<EdgeKey, i64>>,
    pub use_spt_dag: bool,
}

/// The tick's observations with each local neighbor's incoming edge marked as it stands now:
/// `link_down` if its interface is down or its probes are silent. Borrowed when nothing changed,
/// which is always the case on the tick that built them.
fn restamp_local_links<'a>(
    cfg: &AgentConfig,
    iface_down: &BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
    observations: &'a BTreeMap<EdgeKey, DirectedObservation>,
) -> Cow<'a, BTreeMap<EdgeKey, DirectedObservation>> {
    let mut out = Cow::Borrowed(observations);
    for adj in &cfg.probe.adjacencies {
        let key = EdgeKey::new(adj.peer_id, cfg.probe.node_id);
        let down = iface_down.contains(&adj.peer_id) || silent_down.contains(&adj.peer_id);
        if observations.get(&key).is_some_and(|o| o.link_down != down) {
            if let Some(o) = out.to_mut().get_mut(&key) {
                o.link_down = down;
            }
        }
    }
    out
}

#[derive(Debug, Default)]
struct RepairCounts {
    direct_lfa: usize,
    protected: usize,
    unencodable: usize,
    budget_exceeded: usize,
    unreachable: usize,
}

impl RepairCounts {
    fn add(
        &mut self,
        fa: &FlexAlgoDef,
        service_func: u16,
        me: NodeId,
        dst: NodeId,
        rep: &TiLfaRepair,
        ua_table: Option<&UaTable>,
    ) {
        let bucket = match rep.status {
            RepairStatus::DirectLfa => &mut self.direct_lfa,
            RepairStatus::Protected => {
                let encodable = rep.first_hop.is_some_and(|nh| {
                    encode_protected_repair(fa, service_func, me, nh, dst, rep, ua_table).is_ok()
                });
                if encodable {
                    &mut self.protected
                } else {
                    &mut self.unencodable
                }
            }
            RepairStatus::UnprotectedSlotBudgetExceeded { .. } => &mut self.budget_exceeded,
            RepairStatus::Unreachable => &mut self.unreachable,
        };
        *bucket += 1;
    }
}

/// Tracks owner-quantized baseline one-way delay (microseconds) with hysteresis per peer.
#[derive(Debug, Default)]
pub(crate) struct DelayQuantizer {
    last_us: BTreeMap<NodeId, i32>,
}

impl DelayQuantizer {
    /// Returns `(quantized_delay_us, changed)`. Changes only when delta exceeds hysteresis.
    pub(crate) fn update(&mut self, peer: NodeId, raw_delay_us: i32) -> (i32, bool) {
        let q = ((raw_delay_us as f64 / DELAY_QUANT_STEP_US as f64).round() as i32)
            .saturating_mul(DELAY_QUANT_STEP_US);
        match self.last_us.get(&peer).copied() {
            Some(prev) if (raw_delay_us.saturating_sub(prev)).abs() < DELAY_QUANT_HYST_US => {
                (prev, false)
            }
            Some(prev) if q == prev => (prev, false),
            _ => {
                self.last_us.insert(peer, q);
                (q, true)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PlrHoldState {
    pub(crate) failed_nh: NodeId,
    pub(crate) entered_mono_s: u64,
    pub(crate) hold_s: u64,
    /// Insertion order across holds; `entered_mono_s` is too coarse to order two of them.
    pub(crate) seq: u64,
    /// Pre-failure frozen table & repairs snapshot so hold period actually uses TI-LFA (Opus P0-3, W5 #7 Rc).
    pub(crate) frozen_table: Rc<FlexAlgoTable>,
    pub(crate) frozen_repairs: BTreeMap<(NodeId, NodeId), TiLfaRepair>,
}

/// Per-algo BLAKE3 memoization slot for `recompute_and_plan` (H6-X4).
#[derive(Debug, Clone)]
struct FlexMemoEntry {
    key: [u8; 32],
    used_rtt_fallback: bool,
    plan: Option<Arc<FlexDataplanePlan>>,
    snap: FlexAlgoStatusSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlexAlgoStatusSnapshot {
    pub algo: u8,
    pub table_id: u32,
    pub route_proto: u8,
    pub capability_ready: bool,
    pub participating: bool,
    pub participants: Vec<u16>,
    pub used_rtt_fallback: bool,
    pub min_cycle_weight: f64,
    pub repairs_direct_lfa: usize,
    pub repairs_protected: usize,
    /// `Protected` by CSPF but no carrier can be encoded. Says nothing about installed routes:
    /// outside VRF mode a carrier never covers SID-addressed traffic.
    pub repairs_unencodable: usize,
    pub repairs_budget_exceeded: usize,
    pub repairs_unreachable: usize,
    pub plr_hold_active: bool,
    pub plr_failed_neighbors: Vec<u16>,
}

/// Ordered per-algo kernel dataplane plan.
/// `plr_first_hop_routes` MUST be installed and verified BEFORE `dest_routes` (Opus P0-3 / Probe #3).
#[derive(Debug, Clone)]
pub(crate) struct FlexDataplanePlan {
    pub(crate) algo: u8,
    pub(crate) rule: (u32, std::net::Ipv6Addr, u8, u32, u8),
    pub(crate) unreachable_guard: DesiredV6Route,
    pub(crate) local_sids: Vec<DesiredV6Route>,
    pub(crate) plr_first_hop_routes: Vec<DesiredV6Route>,
    pub(crate) dest_routes: Vec<DesiredV6Route>,
}

pub(crate) struct FlexAlgoRuntime {
    pub(crate) adverts: FloodDb<u8, FlexAlgoAdvert>,
    pub(crate) edge_attrs: FloodDb<NodeId, EdgeAttrEntry>,
    pub(crate) quantizer: DelayQuantizer,
    flex_seq: u64,
    edge_attr_seq: u64,
    attr_gen16: u16,
    last_flex_tx_s: Option<u64>,
    last_attr_tx_s: Option<u64>,
    /// Preserves a suppressed `DelayQuantizer` change across rate-limited ticks until actually sent.
    pending_quant_change: bool,
    pub(crate) attr_limiter: veer_common::OriginationLimiter,
    pub(crate) attr_orig_refresh: u64,
    pub(crate) attr_orig_quant: u64,
    /// Highest boot epoch per node that already requested a re-origination.
    reorig_epochs: BTreeMap<NodeId, u64>,
    reorig_requested: bool,
    /// Not an `OriginationLimiter`: that one resets its backoff after twice the current gap, so
    /// requests 10 s apart would never back off.
    reorig_last_s: Option<u64>,
    reorig_gap_s: u64,
    followup_s: Option<u64>,
    pub(crate) tables: BTreeMap<u8, Rc<FlexAlgoTable>>,
    pub(crate) repairs: BTreeMap<(u8, NodeId, NodeId), TiLfaRepair>,
    pub(crate) plr_holds: BTreeMap<(u8, NodeId), PlrHoldState>,
    plr_hold_seq: u64,
    memo: BTreeMap<u8, FlexMemoEntry>,
    cached_cap_ready: Option<(u64, bool)>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) memo_hits: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) memo_misses: u64,
    pub(crate) dataplane_errors: u64,
}

impl FlexAlgoRuntime {
    pub(crate) fn new(cfg: &AgentConfig) -> Self {
        let ttl_s = cfg.probe.lsa_ttl_s.max(EDGE_ATTR_REFRESH_S * 3);
        let caps = veer_common::scale::FloodCapacities::derive(cfg.probe.max_nodes);
        let evict_s = cfg.probe.flood_evict_after_s;
        let max_attr_ms = EDGE_ATTR_REFRESH_S * 1000;
        Self {
            adverts: FloodDb::with_eviction(ttl_s, caps.flex_adverts, evict_s),
            edge_attrs: FloodDb::with_eviction(ttl_s, caps.edge_keys, evict_s),
            quantizer: DelayQuantizer::default(),
            flex_seq: 0,
            edge_attr_seq: 0,
            attr_gen16: 1,
            last_flex_tx_s: None,
            last_attr_tx_s: None,
            pending_quant_change: false,
            attr_limiter: veer_common::OriginationLimiter::new(
                cfg.effective_lsa_min_interval_ms(),
                max_attr_ms,
            ),
            attr_orig_refresh: 0,
            attr_orig_quant: 0,
            reorig_epochs: BTreeMap::new(),
            reorig_requested: false,
            reorig_last_s: None,
            reorig_gap_s: FLEX_REORIGINATE_MIN_S,
            followup_s: None,
            tables: BTreeMap::new(),
            repairs: BTreeMap::new(),
            plr_holds: BTreeMap::new(),
            plr_hold_seq: 0,
            memo: BTreeMap::new(),
            cached_cap_ready: None,
            memo_hits: 0,
            memo_misses: 0,
            dataplane_errors: 0,
        }
    }

    pub(crate) fn local_attr_gen16(&self, cfg: &AgentConfig) -> u16 {
        if cfg.flex_algos.is_empty() {
            0
        } else {
            self.attr_gen16
        }
    }

    #[allow(dead_code)]
    pub(crate) fn accept_advert(&mut self, pkt: &FlexAlgoPacket, now_ns: i64) -> bool {
        self.accept_advert_detailed(pkt, now_ns).is_accepted()
    }

    pub(crate) fn accept_advert_detailed(
        &mut self,
        pkt: &FlexAlgoPacket,
        now_ns: i64,
    ) -> veer_common::FloodAcceptOutcome {
        let adv = FlexAlgoAdvert {
            origin: pkt.origin,
            algo: pkt.algo,
            participating: pkt.participating,
            priority: pkt.priority,
            fad_digest: pkt.fad_digest,
        };
        let outcome = self.adverts.accept_detailed(
            pkt.origin,
            pkt.algo,
            pkt.boot_epoch,
            pkt.seq,
            adv,
            now_ns,
        );
        // A new origin or boot epoch holds none of our Flex state, neighbor or not.
        if outcome.is_accepted() {
            self.request_reorigination(pkt.origin, pkt.boot_epoch);
        }
        outcome
    }

    #[allow(dead_code)]
    pub(crate) fn accept_edge_attr(&mut self, pkt: &EdgeAttrPacket, now_ns: i64) -> bool {
        self.accept_edge_attr_detailed(pkt, now_ns).is_accepted()
    }

    pub(crate) fn accept_edge_attr_detailed(
        &mut self,
        pkt: &EdgeAttrPacket,
        now_ns: i64,
    ) -> veer_common::FloodAcceptOutcome {
        let mut any_new = false;
        let mut any_cap = false;
        let mut any_older = false;
        for entry in &pkt.entries {
            match self.edge_attrs.accept_detailed(
                pkt.origin,
                entry.peer_id,
                pkt.boot_epoch,
                pkt.seq,
                entry.clone(),
                now_ns,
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

    /// Asks for an early FlexAlgo advert and EdgeAttr because `node` started `boot_epoch` without
    /// them. One request per `(node, boot_epoch)`: a probe reset and the advert of the same restart
    /// coalesce. `node` is the local node when our own epoch moved and peers must hear from it.
    pub(crate) fn request_reorigination(&mut self, node: NodeId, boot_epoch: u64) {
        let seen = self.reorig_epochs.entry(node).or_insert(0);
        if boot_epoch > *seen {
            *seen = boot_epoch;
            self.reorig_requested = true;
        }
    }

    /// Runs before the tick builds any frame. Makes both Flex originations due when a request passes
    /// the rate limit, or its follow-up is due. Returns `true` only for the former, when the caller
    /// must re-originate its LSAs too. A rate-limited request stays pending.
    pub(crate) fn begin_tick_reorigination(&mut self, mono_s: u64) -> bool {
        let fire = self.reorig_requested && self.take_reorigination_slot(mono_s);
        if fire {
            self.reorig_requested = false;
            self.followup_s = Some(mono_s + FLEX_REORIGINATE_FOLLOWUP_S);
        } else if self.followup_s.is_some_and(|due| mono_s >= due) {
            self.followup_s = None;
        } else {
            return false;
        }
        self.last_flex_tx_s = None;
        self.last_attr_tx_s = None;
        fire
    }

    fn take_reorigination_slot(&mut self, mono_s: u64) -> bool {
        if let Some(last) = self.reorig_last_s {
            let elapsed = mono_s.saturating_sub(last);
            if elapsed < self.reorig_gap_s {
                return false;
            }
            self.reorig_gap_s = if elapsed >= FLEX_REORIGINATE_QUIET_S {
                FLEX_REORIGINATE_MIN_S
            } else {
                (self.reorig_gap_s * 2).min(EDGE_ATTR_REFRESH_S)
            };
        }
        self.reorig_last_s = Some(mono_s);
        true
    }

    /// Registry revocation or key rotation. Forgets the epoch watermark too, which a compromised
    /// key may have pushed to `u64::MAX`.
    pub(crate) fn purge_origin(&mut self, origin: NodeId) {
        self.adverts.purge_origin(origin);
        self.edge_attrs.purge_origin(origin);
        self.reorig_epochs.remove(&origin);
    }

    pub(crate) fn expire(&mut self, now_ns: i64) {
        self.adverts.expire(now_ns);
        self.edge_attrs.expire(now_ns);
    }

    pub(crate) fn evict_silent(&mut self, now_ns: i64) -> usize {
        self.adverts.evict_silent(now_ns) + self.edge_attrs.evict_silent(now_ns)
    }

    /// Generates outbound `MsgType::FlexAlgo` and `MsgType::EdgeAttr` wire frames when due.
    pub(crate) fn maybe_build_outbound_packets(
        &mut self,
        cfg: &AgentConfig,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        outgoing_delay_us: &BTreeMap<NodeId, i32>,
        mono_s: u64,
    ) -> Vec<Vec<u8>> {
        if cfg.flex_algos.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let ttl = cfg.lsa_flood_ttl.clamp(1, 16);

        let flex_due = self
            .last_flex_tx_s
            .is_none_or(|last| mono_s.saturating_sub(last) >= FLEX_ADVERT_REFRESH_S);
        if flex_due {
            self.last_flex_tx_s = Some(mono_s);
            for fa in &cfg.flex_algos {
                self.flex_seq += 1;
                let pkt = FlexAlgoPacket {
                    origin: cfg.probe.node_id,
                    ttl,
                    boot_epoch,
                    seq: self.flex_seq,
                    algo: fa.algo,
                    participating: true,
                    priority: fa.priority,
                    fad_digest: fa.digest(),
                };
                if let Ok(wire) = encode_flex_algo_with_key(&pkt, my_auth_key) {
                    out.push(wire);
                }
            }
        }

        let mut entries = Vec::with_capacity(cfg.probe.adjacencies.len());
        for adj in &cfg.probe.adjacencies {
            // Without a current measurement (a restarting peer resets the gauge) repeat the last
            // value quantized from one, so a send never drops a known edge. Never fabricate a
            // delay for an adjacency that was never measured (Opus P1-4).
            let (q_us, changed) = match outgoing_delay_us.get(&adj.peer_id) {
                Some(&raw_us) => self.quantizer.update(adj.peer_id, raw_us),
                None => match self.quantizer.last_us.get(&adj.peer_id) {
                    Some(&last_us) => (last_us, false),
                    None => continue,
                },
            };
            if changed {
                self.pending_quant_change = true;
            }
            entries.push(EdgeAttrEntry {
                peer_id: adj.peer_id,
                attr_gen16: self.attr_gen16,
                affinity_bits: adj.affinity_bits,
                quantized_delay_us: q_us,
                srlg_ids: adj
                    .srlg_ids
                    .iter()
                    .copied()
                    .take(veer_common::MAX_SRLG_PER_EDGE)
                    .collect(),
            });
        }
        let refresh_due = self
            .last_attr_tx_s
            .is_none_or(|last| mono_s.saturating_sub(last) >= EDGE_ATTR_REFRESH_S);
        if !entries.is_empty() && (refresh_due || self.pending_quant_change) {
            let trig = if refresh_due {
                veer_common::OriginationTrigger::Refresh
            } else {
                veer_common::OriginationTrigger::Delta
            };
            let now_ms = mono_s.saturating_mul(1000);
            if self.attr_limiter.poll(now_ms, trig).should_send() {
                if self.pending_quant_change {
                    self.attr_gen16 = self.attr_gen16.wrapping_add(1).max(1);
                    for e in &mut entries {
                        e.attr_gen16 = self.attr_gen16;
                    }
                    self.pending_quant_change = false;
                    self.attr_orig_quant = self.attr_orig_quant.saturating_add(1);
                } else {
                    self.attr_orig_refresh = self.attr_orig_refresh.saturating_add(1);
                }
                self.last_attr_tx_s = Some(mono_s);
                for chunk in entries.chunks(veer_common::MAX_EDGE_ATTR_ENTRIES) {
                    self.edge_attr_seq += 1;
                    let pkt = EdgeAttrPacket {
                        origin: cfg.probe.node_id,
                        ttl,
                        boot_epoch,
                        seq: self.edge_attr_seq,
                        entries: chunk.to_vec(),
                    };
                    if let Ok(wire) = encode_edge_attr_with_key(&pkt, my_auth_key) {
                        out.push(wire);
                    }
                }
            }
        }
        out
    }

    /// Whether a received advert already shows this node's FAD losing the election, as
    /// `compute_flex_algo_table_for_node` would find it.
    fn lost_election(&self, me: NodeId, fa: &FlexAlgoDef) -> bool {
        self.adverts
            .iter()
            .filter(|&(&(origin, algo), adv)| algo == fa.algo && origin != me && adv.participating)
            .map(|(_, adv)| adv)
            .max_by_key(|adv| (adv.priority, adv.origin))
            .is_some_and(|w| {
                (w.priority, w.origin) > (fa.priority, me) && w.fad_digest != fa.digest()
            })
    }

    /// Per-algo next hops that may keep a pre-restart route. An algo this node is known to have
    /// lost has no entry, so it fails closed.
    pub(crate) fn restart_retain_hops(
        &self,
        cfg: &AgentConfig,
        known: &RetainInputs<'_>,
        resolve_ifindex: impl Fn(&str) -> Option<u32>,
    ) -> BTreeMap<u8, FlexRetainHops> {
        cfg.flex_algos
            .iter()
            .filter(|fa| !self.lost_election(cfg.probe.node_id, fa))
            .map(|fa| {
                (
                    fa.algo,
                    FlexRetainHops::new(cfg, fa, known, &resolve_ifindex),
                )
            })
            .collect()
    }

    /// Returns `true` iff `peer` is either currently held in PLR state or used as a primary ECMP
    /// next-hop by `me` in any active Flex-Algo table (H17 pin rule).
    pub(crate) fn is_active_or_held_neighbor(&self, me: NodeId, peer: NodeId) -> bool {
        if self.plr_holds.keys().any(|&(_, nh)| nh == peer) {
            return true;
        }
        for tbl in self.tables.values() {
            if let Some(&me_idx) = tbl.node_idx.get(&me) {
                if let Some(&peer_idx) = tbl.node_idx.get(&peer) {
                    if let Some(row) = tbl.next_hops.first() {
                        if tbl.next_hops_owner == Some(me_idx)
                            && row.iter().any(|nhs| nhs.contains(&peer_idx))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Neighbors under an unexpired PLR hold in any Flex-Algo.
    pub(crate) fn plr_held_neighbors(&self, mono_s: u64) -> BTreeSet<NodeId> {
        self.plr_holds
            .values()
            .filter(|h| mono_s < h.entered_mono_s.saturating_add(h.hold_s))
            .map(|h| h.failed_nh)
            .collect()
    }

    /// Returns `true` iff `algo` has a live Flex-Algo table at `me` with at least one ECMP next-hop
    /// toward `dst` (Gate W4 P2-9: ensures unreachable participants do not mark Flex L2 PWs `up`).
    pub(crate) fn has_route_to(&self, algo: u8, me: NodeId, dst: NodeId) -> bool {
        self.tables
            .get(&algo)
            .is_some_and(|tbl| !tbl.ecmp_next_hops(me, dst).is_empty())
    }

    /// Triggers PLR hold state, freezing the pre-failure table and repairs for `fa.plr_hold_s`.
    /// Returns `true` if any algo entered a new hold, so there is a repair to install.
    pub(crate) fn on_neighbor_down(
        &mut self,
        cfg: &AgentConfig,
        failed_nh: NodeId,
        mono_s: u64,
    ) -> bool {
        let me = cfg.probe.node_id;
        let mut new_hold = false;
        for fa in &cfg.flex_algos {
            let Some(table) = self.tables.get(&fa.algo) else {
                continue;
            };
            let uses_nh = table
                .participants
                .iter()
                .any(|&dst| dst != me && table.ecmp_next_hops(me, dst).contains(&failed_nh));
            if uses_nh {
                let frozen_repairs: BTreeMap<(NodeId, NodeId), TiLfaRepair> = self
                    .repairs
                    .iter()
                    .filter(|&(&(a, pnh, _), _)| a == fa.algo && pnh == failed_nh)
                    .map(|(&(_, pnh, dst), rep)| ((pnh, dst), rep.clone()))
                    .collect();
                self.plr_hold_seq += 1;
                new_hold |= !self.plr_holds.contains_key(&(fa.algo, failed_nh));
                self.plr_holds
                    .entry((fa.algo, failed_nh))
                    .or_insert(PlrHoldState {
                        failed_nh,
                        entered_mono_s: mono_s,
                        hold_s: fa.plr_hold_s,
                        seq: self.plr_hold_seq,
                        frozen_table: Rc::clone(table),
                        frozen_repairs,
                    });
            }
        }
        new_hold
    }

    /// Plans from `inputs` under the node sets as they are now: the one path for `sec_tick` and
    /// for a neighbor loss detected between ticks. `iface_down` holds the neighbors whose
    /// interface is down.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_current_view(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        inputs: &FlexTickInputs,
        iface_down: &BTreeSet<NodeId>,
        sets: FlexLinkSets<'_>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        mono_s: u64,
        ua_table: Option<&UaTable>,
    ) -> (Vec<Arc<FlexDataplanePlan>>, Vec<FlexAlgoStatusSnapshot>) {
        let stamped = restamp_local_links(cfg, iface_down, sets.silent_down, &inputs.observations);
        let (down, observations) = flex_link_view(cfg.probe.node_id, sets, &stamped);
        self.recompute_and_plan_with_v3(
            cfg,
            lsa_db,
            &observations,
            &inputs.indep_rtts,
            &down,
            active_outbound,
            mono_s,
            inputs.use_spt_dag,
            ua_table,
        )
    }

    /// Builds a deterministic `FlexGraphInput` using ONLY flooded `EdgeAttr` owner values.
    /// Fails closed (excludes edges lacking owner attributes or holding a stale `attr_gen16`) for constrained/delay algos.
    pub(crate) fn build_flex_graph_input(
        &self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        observations: &BTreeMap<EdgeKey, DirectedObservation>,
        indep_rtts: &BTreeMap<EdgeKey, i64>,
        down_peers: &BTreeSet<NodeId>,
        fad: &FlexAlgoDef,
    ) -> FlexGraphInput {
        // Map each LSA origin (sender/owner of its own EdgeAttr packets) to its advertised attr_gen16.
        // Note: `e.peer_id -> origin` is an incoming edge at `origin`, so `e.attr_gen16` belongs to
        // `origin` (NOT to `e.peer_id`). Compare `ek.src`'s EdgeAttr against `ek.src`'s own LSA gen.
        let mut nodes_set = BTreeSet::new();
        nodes_set.insert(cfg.probe.node_id);

        let mut adverts = BTreeMap::new();
        adverts.insert(
            cfg.probe.node_id,
            FlexAlgoAdvert {
                origin: cfg.probe.node_id,
                algo: fad.algo,
                participating: true,
                priority: fad.priority,
                fad_digest: fad.digest(),
            },
        );
        for (&(origin, algo), adv) in self.adverts.iter() {
            if algo == fad.algo {
                nodes_set.insert(origin);
                if origin != cfg.probe.node_id {
                    adverts.insert(origin, *adv);
                }
            }
        }

        let has_constraints = fad.include_any_affinity != 0
            || fad.exclude_any_affinity != 0
            || !fad.exclude_srlg.is_empty();
        let needs_attr = has_constraints || fad.metric == FlexMetricKind::QuantizedBaselineDelay;

        let local_adjs: BTreeMap<NodeId, &veer_common::AdjConfig> = cfg
            .probe
            .adjacencies
            .iter()
            .map(|a| (a.peer_id, a))
            .collect();

        let mut edges = BTreeMap::new();
        let mut last_src_gen: Option<(NodeId, u16, Option<u64>)> = None;
        for (&ek, obs) in observations {
            nodes_set.insert(ek.src);
            nodes_set.insert(ek.dst);
            if obs.link_down || (ek.src == cfg.probe.node_id && down_peers.contains(&ek.dst)) {
                continue;
            }
            let rtt_ms = indep_rtts
                .get(&ek)
                .map(|&ns| ns as f64 / 1_000_000.0)
                .unwrap_or(0.0);

            let edge_mtu = if obs.mtu_verified {
                obs.effective_mtu
            } else {
                1280
            };
            let attr_meta = if ek.src == cfg.probe.node_id {
                local_adjs.get(&ek.dst).map(|adj| EdgeFlexMeta {
                    owner: ek.src,
                    affinity_bits: adj.affinity_bits,
                    srlg_ids: adj.srlg_ids.clone(),
                    quantized_delay_ms: self.quantizer.last_us.get(&ek.dst).copied().unwrap_or(0)
                        as f64
                        / 1000.0,
                    loss_ratio: obs.loss_long,
                    rtt_ms,
                    effective_mtu: edge_mtu,
                })
            } else {
                let (expected_gen, lsa_epoch) = match last_src_gen {
                    Some((prev, g, ep)) if prev == ek.src => (g, ep),
                    _ => {
                        let g = lsa_db.origin_attr_gen16(ek.src);
                        let ep = lsa_db.current_epoch(ek.src);
                        last_src_gen = Some((ek.src, g, ep));
                        (g, ep)
                    }
                };
                self.edge_attrs.get(ek.src, &ek.dst).and_then(|ea| {
                    // Reject stale EdgeAttr (Opus P1-3): ek.src's own LSA names its generation. One
                    // ahead of it (serial arithmetic) in the same boot epoch is the newer value,
                    // sent before the LSA that announces it.
                    if expected_gen != 0 && ea.attr_gen16 != expected_gen {
                        let ahead = (ea.attr_gen16.wrapping_sub(expected_gen) as i16) > 0;
                        let attr_epoch = self.edge_attrs.version(ek.src, &ek.dst).map(|v| v.0);
                        if !ahead || attr_epoch != lsa_epoch {
                            return None;
                        }
                    }
                    Some(EdgeFlexMeta {
                        owner: ek.src,
                        affinity_bits: ea.affinity_bits,
                        srlg_ids: ea.srlg_ids.clone(),
                        quantized_delay_ms: ea.quantized_delay_us as f64 / 1000.0,
                        loss_ratio: obs.loss_long,
                        rtt_ms,
                        effective_mtu: edge_mtu,
                    })
                })
            };

            let meta = match attr_meta {
                Some(m) => m,
                None if needs_attr => continue, // Fail-closed when owner EdgeAttr is missing (Opus P0-4).
                None => EdgeFlexMeta {
                    owner: ek.src,
                    affinity_bits: 0,
                    srlg_ids: Vec::new(),
                    quantized_delay_ms: 0.0,
                    loss_ratio: obs.loss_long,
                    rtt_ms,
                    effective_mtu: edge_mtu,
                },
            };
            edges.insert(ek, meta);
        }

        FlexGraphInput {
            nodes: nodes_set.into_iter().collect(),
            edges,
            adverts,
        }
    }

    /// Zero-allocation chunk-buffered BLAKE3 memoization key covering every input that can affect
    /// `compute_flex_algo_table_for_node`, TI-LFA repairs, and `build_flex_plan` (H6-X4).
    /// Uses `FloodDb::gen()` + `LsaDb::flex_meta_gen()` so steady ticks avoid rescanning `adverts`
    /// and `edge_attrs`, achieving `< 0.1 ms` per tick at `N = 200, d = 10`.
    #[allow(clippy::too_many_arguments)]
    fn compute_memo_key(
        &self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        observations: &BTreeMap<EdgeKey, DirectedObservation>,
        indep_rtts: &BTreeMap<EdgeKey, i64>,
        down_peers: &BTreeSet<NodeId>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        fa: &FlexAlgoDef,
        cap_ready: bool,
        include_rtt_fallback: bool,
        use_spt_dag: bool,
        ua_digest: Option<[u8; 32]>,
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        let flush = |h: &mut blake3::Hasher, buf: &[u8; 512], pos: &mut usize| {
            if *pos > 0 {
                h.update(&buf[..*pos]);
                *pos = 0;
            }
        };
        let push = |h: &mut blake3::Hasher, buf: &mut [u8; 512], pos: &mut usize, data: &[u8]| {
            if *pos + data.len() > buf.len() {
                h.update(&buf[..*pos]);
                *pos = 0;
            }
            if data.len() > buf.len() {
                h.update(data);
            } else {
                buf[*pos..*pos + data.len()].copy_from_slice(data);
                *pos += data.len();
            }
        };

        let me = cfg.probe.node_id;
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &[
                u8::from(cap_ready),
                fa.algo,
                fa.priority,
                fa.route_proto,
                fa.metric as u8,
                u8::from(include_rtt_fallback),
                u8::from(use_spt_dag),
            ],
        );
        push(&mut h, &mut buf, &mut pos, &fa.digest());
        push(&mut h, &mut buf, &mut pos, &fa.table_id.to_le_bytes());
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &fa.cycle_epsilon_ms.to_bits().to_le_bytes(),
        );
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &(fa.usid_slot_budget as u64).to_le_bytes(),
        );
        push(&mut h, &mut buf, &mut pos, &fa.plr_hold_s.to_le_bytes());
        push(&mut h, &mut buf, &mut pos, fa.ula_prefix.as_bytes());
        push(&mut h, &mut buf, &mut pos, cfg.sr_dev.as_bytes());
        push(&mut h, &mut buf, &mut pos, &cfg.service_func.to_le_bytes());
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &fa.flex_vrf_table.unwrap_or(u32::MAX).to_le_bytes(),
        );
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &fa.min_link_mtu.unwrap_or(0).to_le_bytes(),
        );
        if let Some(ud) = ua_digest {
            push(&mut h, &mut buf, &mut pos, &[1u8]);
            push(&mut h, &mut buf, &mut pos, &ud);
        } else {
            push(&mut h, &mut buf, &mut pos, &[0u8]);
        }

        // O(1) generation stamps for `adverts`, `edge_attrs`, and `LsaDb` origin
        // `attr_gen16`/caps/boot epoch.
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &self.adverts.gen().to_le_bytes(),
        );
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &self.edge_attrs.gen().to_le_bytes(),
        );
        push(
            &mut h,
            &mut buf,
            &mut pos,
            &lsa_db.flex_meta_gen().to_le_bytes(),
        );

        // Active PLR hold keys for `fa.algo`.
        for (&(algo, failed_nh), hold) in &self.plr_holds {
            if algo == fa.algo {
                push(&mut h, &mut buf, &mut pos, &failed_nh.get().to_le_bytes());
                push(
                    &mut h,
                    &mut buf,
                    &mut pos,
                    &hold.entered_mono_s.to_le_bytes(),
                );
            }
        }
        push(&mut h, &mut buf, &mut pos, &[0xfd]);

        // Local adjacencies, active outbound transport, and local quantized delays.
        for adj in &cfg.probe.adjacencies {
            let act_tid = active_outbound
                .get(&adj.peer_id)
                .copied()
                .unwrap_or(TransportId::PRIMARY);
            let q = self
                .quantizer
                .last_us
                .get(&adj.peer_id)
                .copied()
                .unwrap_or(0);
            let mut rec = [0u8; 11];
            rec[0..2].copy_from_slice(&adj.peer_id.get().to_le_bytes());
            rec[2] = act_tid.get();
            rec[3..7].copy_from_slice(&adj.affinity_bits.to_le_bytes());
            rec[7..11].copy_from_slice(&q.to_le_bytes());
            push(&mut h, &mut buf, &mut pos, &rec);
            for &srlg in &adj.srlg_ids {
                push(&mut h, &mut buf, &mut pos, &srlg.to_le_bytes());
            }
        }
        push(&mut h, &mut buf, &mut pos, &[0xfc]);

        // Chunk-buffered live edge set (and unquantized loss/RTT only when needed by metric or RTT fallback).
        // Opus W3 P2-7: LogLoss never reads `rtt_ms` unless `include_rtt_fallback == true`.
        let hash_unquant_rtt = include_rtt_fallback;
        let hash_loss = fa.metric == FlexMetricKind::LogLoss;
        let hash_mtu = fa.min_link_mtu.is_some();
        let has_down = !down_peers.is_empty();
        for (&ek, obs) in observations {
            if obs.link_down || (has_down && ek.src == me && down_peers.contains(&ek.dst)) {
                continue;
            }
            let packed = ((ek.src.get() as u32) | ((ek.dst.get() as u32) << 16)).to_le_bytes();
            push(&mut h, &mut buf, &mut pos, &packed);
            if hash_mtu {
                let emtu = if obs.mtu_verified {
                    obs.effective_mtu
                } else {
                    1280
                };
                push(&mut h, &mut buf, &mut pos, &emtu.to_le_bytes());
            }
            if hash_loss {
                push(
                    &mut h,
                    &mut buf,
                    &mut pos,
                    &obs.loss_long.to_bits().to_le_bytes(),
                );
            }
            if hash_unquant_rtt {
                let rtt_ns = indep_rtts.get(&ek).copied().unwrap_or(0);
                push(&mut h, &mut buf, &mut pos, &rtt_ns.to_le_bytes());
            }
        }
        flush(&mut h, &buf, &mut pos);
        *h.finalize().as_bytes()
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn recompute_and_plan(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        observations: &BTreeMap<EdgeKey, DirectedObservation>,
        indep_rtts: &BTreeMap<EdgeKey, i64>,
        down_peers: &BTreeSet<NodeId>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        mono_s: u64,
    ) -> (Vec<Arc<FlexDataplanePlan>>, Vec<FlexAlgoStatusSnapshot>) {
        self.recompute_and_plan_with_spt_dag(
            cfg,
            lsa_db,
            observations,
            indep_rtts,
            down_peers,
            active_outbound,
            mono_s,
            false,
        )
    }

    /// Recomputes Flex-Algo tables and TI-LFA plans; uses `veer/v3` SPT-DAG (`A4`) only when
    /// `use_spt_dag == true` (all participants advertise `CAP16_FAD_SEMANTICS_2`), otherwise falls
    /// back to `v2` APSP so mixed-epoch fleets stay bit-identical.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn recompute_and_plan_with_spt_dag(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        observations: &BTreeMap<EdgeKey, DirectedObservation>,
        indep_rtts: &BTreeMap<EdgeKey, i64>,
        down_peers: &BTreeSet<NodeId>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        mono_s: u64,
        use_spt_dag: bool,
    ) -> (Vec<Arc<FlexDataplanePlan>>, Vec<FlexAlgoStatusSnapshot>) {
        self.recompute_and_plan_with_v3(
            cfg,
            lsa_db,
            observations,
            indep_rtts,
            down_peers,
            active_outbound,
            mono_s,
            use_spt_dag,
            None,
        )
    }

    /// Wave 5 PR 11: Recomputes Flex-Algo tables and TI-LFA plans with optional advertised
    /// [`UaTable`] for `ua_alloc = "local-index"` algos (requires `CAP16_FAD_SEMANTICS_2` from
    /// all participants; fails closed otherwise).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn recompute_and_plan_with_v3(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        observations: &BTreeMap<EdgeKey, DirectedObservation>,
        indep_rtts: &BTreeMap<EdgeKey, i64>,
        down_peers: &BTreeSet<NodeId>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        mono_s: u64,
        use_spt_dag: bool,
        ua_table: Option<&UaTable>,
    ) -> (Vec<Arc<FlexDataplanePlan>>, Vec<FlexAlgoStatusSnapshot>) {
        if cfg.flex_algos.is_empty() {
            return (Vec::new(), Vec::new());
        }

        // Expire completed PLR hold timers (RFC 8333 style).
        self.plr_holds
            .retain(|_, h| mono_s < h.entered_mono_s.saturating_add(h.hold_s));

        // Capability gate cached per `lsa_db.flex_meta_gen()` (O(1) on steady ticks).
        let meta_gen = lsa_db.flex_meta_gen();
        let cap_ready = match self.cached_cap_ready {
            Some((g, val)) if g == meta_gen => val,
            _ => {
                let val = !lsa_db.has_remote_origins(cfg.probe.node_id)
                    || lsa_db.all_origins_support(LSA_CAP_FLEX_ALGO);
                self.cached_cap_ready = Some((meta_gen, val));
                val
            }
        };

        let me = cfg.probe.node_id;
        let mut adj_map_opt: Option<BTreeMap<NodeId, &veer_common::AdjConfig>> = None;

        let mut plans = Vec::with_capacity(cfg.flex_algos.len());
        let mut snaps = Vec::with_capacity(cfg.flex_algos.len());

        for (idx, fa) in cfg.flex_algos.iter().enumerate() {
            let needs_local_ua = fa.ua_alloc == Some(UaAlloc::LocalIndex);
            let algo_ua_table = if needs_local_ua { ua_table } else { None };
            let algo_ua_digest = algo_ua_table.map(|t| t.digest());
            // Wave 5 PR 11: Local-index uA algos strictly require CAP16_FAD_SEMANTICS_2 from all
            // participants (`use_spt_dag == true`) AND a live UaTable; fail closed otherwise.
            let algo_cap_ready =
                cap_ready && (!needs_local_ua || (use_spt_dag && algo_ua_table.is_some()));

            let prev_rtt_fb = self.memo.get(&fa.algo).is_some_and(|m| m.used_rtt_fallback);
            let memo_key = self.compute_memo_key(
                cfg,
                lsa_db,
                observations,
                indep_rtts,
                down_peers,
                active_outbound,
                fa,
                algo_cap_ready,
                prev_rtt_fb,
                use_spt_dag,
                algo_ua_digest,
            );
            if let Some(cached) = self.memo.get(&fa.algo) {
                if cached.key == memo_key {
                    self.memo_hits = self.memo_hits.saturating_add(1);
                    snaps.push(cached.snap.clone());
                    if let Some(ref p) = cached.plan {
                        plans.push(Arc::clone(p));
                    }
                    continue;
                }
            }
            self.memo_misses = self.memo_misses.saturating_add(1);

            let table_opt = if needs_local_ua && (!use_spt_dag || algo_ua_table.is_none()) {
                None
            } else {
                let input = self.build_flex_graph_input(
                    cfg,
                    lsa_db,
                    observations,
                    indep_rtts,
                    down_peers,
                    fa,
                );
                compute_flex_algo_table_for_node_with_mode(fa, &input, Some(me), use_spt_dag)
            };
            let Some(table) = table_opt else {
                // Opus W3 P2-2: Clear stale table and repairs so a later `on_neighbor_down`
                // cannot freeze an obsolete topology into `PlrHoldState`.
                self.tables.remove(&fa.algo);
                self.repairs.retain(|&(a, _, _), _| a != fa.algo);
                let snap = FlexAlgoStatusSnapshot {
                    algo: fa.algo,
                    table_id: fa.table_id,
                    route_proto: fa.route_proto,
                    capability_ready: algo_cap_ready,
                    participating: false,
                    participants: Vec::new(),
                    used_rtt_fallback: false,
                    min_cycle_weight: 0.0,
                    repairs_direct_lfa: 0,
                    repairs_protected: 0,
                    repairs_unencodable: 0,
                    repairs_budget_exceeded: 0,
                    repairs_unreachable: 0,
                    plr_hold_active: false,
                    plr_failed_neighbors: Vec::new(),
                };
                let plan_opt = if cap_ready {
                    build_withdraw_only_flex_plan(fa).ok().map(Arc::new)
                } else {
                    None
                };
                let final_key = if prev_rtt_fb {
                    self.compute_memo_key(
                        cfg,
                        lsa_db,
                        observations,
                        indep_rtts,
                        down_peers,
                        active_outbound,
                        fa,
                        algo_cap_ready,
                        false,
                        use_spt_dag,
                        algo_ua_digest,
                    )
                } else {
                    memo_key
                };
                self.memo.insert(
                    fa.algo,
                    FlexMemoEntry {
                        key: final_key,
                        used_rtt_fallback: false,
                        plan: plan_opt.clone(),
                        snap: snap.clone(),
                    },
                );
                snaps.push(snap);
                if let Some(plan) = plan_opt {
                    plans.push(plan);
                }
                continue;
            };

            let participating = table.is_participating(me);
            let mut counts = RepairCounts::default();

            // Prune stale repairs from previous topologies before inserting current ones (Opus P0-3).
            // H6-X3: Batch failure SPTs per distinct `primary_nh` instead of 2N per-destination Dijkstras.
            self.repairs.retain(|&(a, _, _), _| a != fa.algo);
            for (primary_nh, dst, rep) in compute_tilfa_repairs_for_plr(&table, me) {
                counts.add(fa, cfg.service_func, me, dst, &rep, algo_ua_table);
                self.repairs.insert((fa.algo, primary_nh, dst), rep);
            }

            let active_holds: Vec<&PlrHoldState> = self
                .plr_holds
                .iter()
                .filter(|&(&(a, _), _)| a == fa.algo)
                .map(|(_, h)| h)
                .collect();

            let snap = FlexAlgoStatusSnapshot {
                algo: fa.algo,
                table_id: fa.table_id,
                route_proto: fa.route_proto,
                capability_ready: algo_cap_ready,
                participating,
                participants: table.participants.iter().map(|n| n.get()).collect(),
                used_rtt_fallback: table.used_rtt_fallback,
                min_cycle_weight: table.min_cycle_weight,
                repairs_direct_lfa: counts.direct_lfa,
                repairs_protected: counts.protected,
                repairs_unencodable: counts.unencodable,
                repairs_budget_exceeded: counts.budget_exceeded,
                repairs_unreachable: counts.unreachable,
                plr_hold_active: !active_holds.is_empty(),
                plr_failed_neighbors: active_holds.iter().map(|h| h.failed_nh.get()).collect(),
            };

            let plan_opt = if algo_cap_ready {
                let _ = idx;
                let adj_map = adj_map_opt.get_or_insert_with(|| {
                    cfg.probe
                        .adjacencies
                        .iter()
                        .map(|a| (a.peer_id, a))
                        .collect()
                });
                build_flex_plan(
                    cfg,
                    fa,
                    &table,
                    &self.repairs,
                    &active_holds,
                    adj_map,
                    active_outbound,
                    algo_ua_table,
                )
                .ok()
                .map(Arc::new)
            } else {
                None
            };

            let used_rtt_fb = table.used_rtt_fallback;
            let final_key = if used_rtt_fb != prev_rtt_fb {
                self.compute_memo_key(
                    cfg,
                    lsa_db,
                    observations,
                    indep_rtts,
                    down_peers,
                    active_outbound,
                    fa,
                    algo_cap_ready,
                    used_rtt_fb,
                    use_spt_dag,
                    algo_ua_digest,
                )
            } else {
                memo_key
            };
            self.memo.insert(
                fa.algo,
                FlexMemoEntry {
                    key: final_key,
                    used_rtt_fallback: used_rtt_fb,
                    plan: plan_opt.clone(),
                    snap: snap.clone(),
                },
            );
            snaps.push(snap);
            if let Some(plan) = plan_opt {
                plans.push(plan);
            }
            self.tables.insert(fa.algo, Rc::new(table));
        }

        (plans, snaps)
    }
}

fn active_tx_route_endpoint(
    adj: &veer_common::AdjConfig,
    active_outbound: &BTreeMap<NodeId, TransportId>,
) -> (String, Option<std::net::Ipv6Addr>, u16) {
    if adj.has_extra_transports() && adj.transport_mode != TransportMode::PrimaryOnly {
        let tid = active_outbound
            .get(&adj.peer_id)
            .copied()
            .unwrap_or(TransportId::PRIMARY);
        if let Some(tx) = adj.transport_by_id(tid) {
            return (tx.iface, tx.remote_addr6, tx.configured_mtu);
        }
    }
    (adj.iface.clone(), adj.remote_addr6, adj.configured_mtu)
}

/// The seg6 `encap.red` route that carries a TI-LFA repair, MTU-compensated for the carrier.
fn repair_encap_route(
    fa: &FlexAlgoDef,
    (dst, prefix_len): (Ipv6Addr, u8),
    (oif, gateway): (String, Option<Ipv6Addr>),
    link_mtu: u16,
    rep: &TiLfaRepair,
    carrier: Ipv6Addr,
) -> DesiredV6Route {
    let mtu = u32::from(link_mtu).saturating_sub(rep.extra_overhead_bytes as u32)
        + EXTRA_TILFA_HEADROOM_B;
    DesiredV6Route {
        table_id: fa.table_id,
        dst,
        prefix_len,
        proto: fa.route_proto,
        action: RouteActionV6::Unicast,
        oif_name: Some(oif),
        gateway,
        mtu: Some(mtu),
        metric: Some(256),
        nexthop_id: None,
        encap: EncapSpecV6::Seg6 {
            reduced: true,
            segs: vec![carrier],
        },
    }
}

/// Whether a carrier may start at `node`: seg6 routes the new outer DA on our own table and
/// ignores the route's nexthop, so neither `node` nor our next hop to it may be held.
fn carrier_start_clear_of_holds(
    table: &FlexAlgoTable,
    me: NodeId,
    node: NodeId,
    held: &BTreeSet<NodeId>,
) -> bool {
    !held.contains(&node)
        && !table
            .ecmp_next_hops(me, node)
            .first()
            .is_some_and(|h| held.contains(h))
}

/// The table that drives our route to `dst`: that of the newest hold whose failure hit the path
/// we had then, else `oldest`. `holds` is in node-id order.
fn plan_table_for<'a>(
    holds: &[&'a PlrHoldState],
    oldest: &'a FlexAlgoTable,
    me: NodeId,
    dst: NodeId,
) -> &'a FlexAlgoTable {
    holds
        .iter()
        .filter(|h| h.frozen_table.ecmp_next_hops(me, dst).first() == Some(&h.failed_nh))
        .max_by_key(|h| h.seq)
        .map_or(oldest, |h| h.frozen_table.as_ref())
}

/// An unencapsulated route to `adj`, through its per-peer nexthop when it has extra transports.
fn plain_peer_route(
    fa: &FlexAlgoDef,
    (dst, prefix_len): (Ipv6Addr, u8),
    adj: &veer_common::AdjConfig,
    active_outbound: &BTreeMap<NodeId, TransportId>,
) -> DesiredV6Route {
    let (oif_name, gateway, nexthop_id) =
        if adj.has_extra_transports() && adj.transport_mode != TransportMode::PrimaryOnly {
            (
                None,
                None,
                Some(peer_nexthop_id(fa.route_proto, adj.peer_id)),
            )
        } else {
            let (iface, gateway, _) = active_tx_route_endpoint(adj, active_outbound);
            (Some(iface), gateway, None)
        };
    DesiredV6Route {
        table_id: fa.table_id,
        dst,
        prefix_len,
        proto: fa.route_proto,
        action: RouteActionV6::Unicast,
        oif_name,
        gateway,
        mtu: None,
        metric: Some(256),
        nexthop_id,
        encap: EncapSpecV6::None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_flex_plan(
    cfg: &AgentConfig,
    fa: &FlexAlgoDef,
    table: &FlexAlgoTable,
    repairs: &BTreeMap<(u8, NodeId, NodeId), TiLfaRepair>,
    active_holds: &[&PlrHoldState],
    adj_map: &BTreeMap<NodeId, &veer_common::AdjConfig>,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    ua_table: Option<&UaTable>,
) -> Result<FlexDataplanePlan, String> {
    let me = cfg.probe.node_id;
    let (block_addr, block_len) = format_v6_block_32(&fa.ula_prefix)?;
    // Deterministic rule priority keyed by algo ID (not config array index, Opus P2-13).
    let pref = 110u32.saturating_add((fa.algo.saturating_sub(128)) as u32);
    // During PLR hold, drive Step A and Step B from frozen pre-failure snapshots (Opus P0-3),
    // chosen per destination by `plan_table_for`; this is the fallback when no failure hit it.
    let oldest_table: &FlexAlgoTable = active_holds
        .iter()
        .min_by_key(|h| h.seq)
        .map_or(table, |h| h.frozen_table.as_ref());
    let unreachable_guard = DesiredV6Route {
        table_id: fa.table_id,
        dst: block_addr,
        prefix_len: block_len,
        proto: fa.route_proto,
        action: RouteActionV6::Unreachable,
        oif_name: None,
        gateway: None,
        mtu: None,
        metric: Some(4096),
        nexthop_id: None,
        encap: EncapSpecV6::None,
    };

    let mut local_sids = Vec::new();
    let mut plr_first_hop_routes = Vec::new();
    let mut dest_routes = Vec::new();

    if table.is_participating(me) {
        let (my_loc, my_loc_len) = flex_node_locator_48(&fa.ula_prefix, me)?;
        local_sids.push(DesiredV6Route {
            table_id: fa.table_id,
            dst: my_loc,
            prefix_len: my_loc_len,
            proto: fa.route_proto,
            action: RouteActionV6::Unicast,
            oif_name: Some(cfg.sr_dev.clone()),
            gateway: None,
            mtu: None,
            metric: Some(128),
            nexthop_id: None,
            encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndNextCsid),
        });

        for adj in &cfg.probe.adjacencies {
            let (_, active_nh6, _) = active_tx_route_endpoint(adj, active_outbound);
            if let Some(nh6) = active_nh6 {
                if nh6.is_unicast_link_local() {
                    continue; // Opus P1-6: End.X requires ULA/GUA nh6 on strict-lookup kernels.
                }
                // Opus P0-5 + Wave 5 PR 11: install local 16-bit uA NEXT-C-SID at <ula>:<uA>::/48.
                // Under `ua_alloc = "local-index"`, resolve strictly from advertised `ua_table`
                // (fail closed / skip if missing rather than aliasing).
                let ua_func = if fa.ua_alloc == Some(UaAlloc::LocalIndex) {
                    let Some(slot) = ua_table.and_then(|t| t.resolve(me, adj.peer_id)) else {
                        continue;
                    };
                    slot
                } else {
                    flex_adj_func(adj.peer_id)
                };
                let (adj_sid, adj_len) = flex_func_48(&fa.ula_prefix, ua_func)?;
                local_sids.push(DesiredV6Route {
                    table_id: fa.table_id,
                    dst: adj_sid,
                    prefix_len: adj_len,
                    proto: fa.route_proto,
                    action: RouteActionV6::Unicast,
                    oif_name: Some(cfg.sr_dev.clone()),
                    gateway: None,
                    mtu: None,
                    metric: Some(128),
                    nexthop_id: None,
                    encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndXNextCsid { nh6 }),
                });
            }
        }

        let (dt6_sid, dt6_len) = flex_sid_64(&fa.ula_prefix, me, cfg.service_func)?;
        // Use End.DT46 vrftable when flex_vrf_table is configured so IPv4+IPv6 Flex policies decapsulate cleanly (Opus P0-4).
        let dt_spec = match fa.flex_vrf_table {
            Some(vt) => Seg6LocalSpec::EndDt46VrfTable { vrftable: vt },
            None => Seg6LocalSpec::EndDt6Table { table: 255 },
        };
        local_sids.push(DesiredV6Route {
            table_id: fa.table_id,
            dst: dt6_sid,
            prefix_len: dt6_len,
            proto: fa.route_proto,
            action: RouteActionV6::Unicast,
            oif_name: Some(cfg.sr_dev.clone()),
            gateway: None,
            mtu: None,
            metric: Some(128),
            nexthop_id: None,
            encap: EncapSpecV6::Seg6Local(dt_spec),
        });

        let held_set: BTreeSet<NodeId> = active_holds.iter().map(|h| h.failed_nh).collect();
        // Invariant outside VRF mode: no route is written via a held neighbor.
        let via_held_hop = |nh: NodeId| fa.flex_vrf_table.is_none() && held_set.contains(&nh);
        // Held neighbors that got a Step A route, and their native-locator carrier routes.
        let mut step_a_done = BTreeSet::new();
        let mut native_carrier_routes = Vec::new();

        // Step A (strictly first): rewrite held failed_nh /48 inside fa.table_id ONLY (never main / proto 4!).
        for hold in active_holds {
            let failed_nh = hold.failed_nh;
            let rep = hold
                .frozen_repairs
                .get(&(failed_nh, failed_nh))
                .or_else(|| repairs.get(&(fa.algo, failed_nh, failed_nh)));
            let Some(rep) = rep else { continue };
            let Some(r_nh) = rep.first_hop else { continue };
            if via_held_hop(r_nh) {
                continue; // Step B writes the converged or unreachable /48.
            }
            let Some(adj) = adj_map.get(&r_nh) else {
                continue;
            };
            let (act_iface, act_gw, act_mtu) = active_tx_route_endpoint(adj, active_outbound);
            let (dst48, plen) = flex_node_locator_48(&fa.ula_prefix, failed_nh)?;
            step_a_done.insert(failed_nh);
            plr_first_hop_routes.push(DesiredV6Route {
                table_id: fa.table_id,
                dst: dst48,
                prefix_len: plen,
                proto: fa.route_proto,
                action: RouteActionV6::Unicast,
                oif_name: Some(act_iface),
                gateway: act_gw,
                mtu: None,
                metric: Some(256),
                nexthop_id: None,
                encap: EncapSpecV6::None,
            });

            // Invariant outside VRF mode, for both steps: no Flex /48 carries seg6 encap. A /48
            // also matches SID-addressed traffic, and a second encap is dropped at the egress
            // (End.DT6 table 255 holds no SIDs). The carrier goes on <locator>::/64, which no SID
            // or carrier matches. Step A has no /64 in VRF mode, where the tail SID decapsulates
            // into the VRF.
            if fa.flex_vrf_table.is_some() || rep.status != RepairStatus::Protected {
                continue;
            }
            // A stripped local AdjSid gives no guarantee about our route to what remains.
            let first_node = match rep.segments.first() {
                Some(&RepairSegment::NodeSid(n)) => n,
                Some(&RepairSegment::AdjSid(u, _)) if u != me => u,
                _ => continue,
            };
            // Judged in this hold's own table: a failure from before it has already converged.
            if !carrier_start_clear_of_holds(&hold.frozen_table, me, first_node, &held_set) {
                continue;
            }
            if let Ok((_, Some(carrier))) =
                encode_protected_repair(fa, cfg.service_func, me, r_nh, failed_nh, rep, ua_table)
            {
                native_carrier_routes.push(repair_encap_route(
                    fa,
                    (dst48, 64),
                    (cfg.sr_dev.clone(), None),
                    act_mtu,
                    rep,
                    carrier,
                ));
            }
        }

        // Step B (strictly second): install destination /48 routes (PLR repair or steady-state).
        // Skip dst already programmed by Step A so Step A is never overwritten (Opus P0-3). A held
        // neighbor without a Step A route (e.g. ECMP tie with a detour) is handled here.
        for &dst in &oldest_table.participants {
            if dst == me || step_a_done.contains(&dst) {
                continue;
            }
            let dst_table = plan_table_for(active_holds, oldest_table, me, dst);
            let Some(&primary_nh) = dst_table.ecmp_next_hops(me, dst).first() else {
                continue;
            };
            let (dst48, plen) = flex_node_locator_48(&fa.ula_prefix, dst)?;
            if held_set.contains(&primary_nh) {
                // A repair for another held node may cross a held dst's own dead link, so a
                // held dst only takes the converged fallback below.
                let hold = active_holds.iter().find(|h| h.failed_nh == primary_nh);
                let rep = hold
                    .and_then(|h| h.frozen_repairs.get(&(primary_nh, dst)))
                    .or_else(|| repairs.get(&(fa.algo, primary_nh, dst)))
                    .filter(|_| !held_set.contains(&dst));
                if let Some(rep) = rep {
                    if let Some(r_nh) = rep.first_hop {
                        if let Some(adj) = adj_map.get(&r_nh) {
                            match rep.status {
                                RepairStatus::DirectLfa if !via_held_hop(r_nh) => {
                                    dest_routes.push(plain_peer_route(
                                        fa,
                                        (dst48, plen),
                                        adj,
                                        active_outbound,
                                    ));
                                    continue;
                                }
                                RepairStatus::Protected => {
                                    let steered = encode_protected_repair(
                                        fa,
                                        cfg.service_func,
                                        me,
                                        r_nh,
                                        dst,
                                        rep,
                                        ua_table,
                                    )
                                    .ok()
                                    .map(|(steer_nh, carrier)| {
                                        let steer_adj =
                                            adj_map.get(&steer_nh).copied().unwrap_or(*adj);
                                        (steer_nh, steer_adj, carrier)
                                    })
                                    .filter(|&(_, steer_adj, _)| !via_held_hop(steer_adj.peer_id));
                                    if let Some((steer_nh, steer_adj, carrier)) = steered {
                                        let (steer_iface, steer_gw, steer_mtu) =
                                            active_tx_route_endpoint(steer_adj, active_outbound);
                                        let Some(carrier) = carrier else {
                                            dest_routes.push(plain_peer_route(
                                                fa,
                                                (dst48, plen),
                                                steer_adj,
                                                active_outbound,
                                            ));
                                            continue;
                                        };
                                        let uses_local_adj = steer_nh != r_nh
                                            || matches!(rep.segments.first(), Some(RepairSegment::AdjSid(u, _)) if *u == me);
                                        let via = if uses_local_adj {
                                            (steer_iface, steer_gw)
                                        } else {
                                            (cfg.sr_dev.clone(), None)
                                        };
                                        if fa.flex_vrf_table.is_some() {
                                            dest_routes.push(repair_encap_route(
                                                fa,
                                                (dst48, plen),
                                                via,
                                                steer_mtu,
                                                rep,
                                                carrier,
                                            ));
                                            continue;
                                        }
                                        // As in Step A, the carrier takes native locator traffic
                                        // only and the /48 stays plain.
                                        // The carrier's first node, past a local AdjSid that
                                        // steering consumed.
                                        let first_node =
                                            rep.segments.iter().find_map(|s| match *s {
                                                RepairSegment::NodeSid(n) => Some(n),
                                                RepairSegment::AdjSid(u, _) => {
                                                    (u != me).then_some(u)
                                                }
                                            });
                                        if first_node.zip(hold).is_some_and(|(n, h)| {
                                            carrier_start_clear_of_holds(
                                                &h.frozen_table,
                                                me,
                                                n,
                                                &held_set,
                                            )
                                        }) {
                                            native_carrier_routes.push(repair_encap_route(
                                                fa,
                                                (dst48, 64),
                                                via,
                                                steer_mtu,
                                                rep,
                                                carrier,
                                            ));
                                        }
                                        dest_routes.push(plain_peer_route(
                                            fa,
                                            (dst48, plen),
                                            steer_adj,
                                            active_outbound,
                                        ));
                                        continue;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                // Opus P2-14 & P1-3: during PLR hold, NEVER fall back to failed primary_nh; use converged
                // next-hop via active transport / per-peer nexthop or RTN_UNREACHABLE.
                if let Some(&conv_nh) = table.ecmp_next_hops(me, dst).first() {
                    if conv_nh != primary_nh {
                        if let Some(cadj) = adj_map.get(&conv_nh) {
                            dest_routes.push(plain_peer_route(
                                fa,
                                (dst48, plen),
                                cadj,
                                active_outbound,
                            ));
                            continue;
                        }
                    }
                }
                dest_routes.push(DesiredV6Route {
                    table_id: fa.table_id,
                    dst: dst48,
                    prefix_len: plen,
                    proto: fa.route_proto,
                    action: RouteActionV6::Unreachable,
                    oif_name: None,
                    gateway: None,
                    mtu: None,
                    metric: Some(256),
                    nexthop_id: None,
                    encap: EncapSpecV6::None,
                });
                continue;
            }
            if let Some(adj) = adj_map.get(&primary_nh) {
                dest_routes.push(plain_peer_route(fa, (dst48, plen), adj, active_outbound));
            }
        }
        // Encap routes follow every plain route, and a failure here never blocks the others.
        dest_routes.append(&mut native_carrier_routes);
    }

    Ok(FlexDataplanePlan {
        algo: fa.algo,
        rule: (pref, block_addr, block_len, fa.table_id, fa.route_proto),
        unreachable_guard,
        local_sids,
        plr_first_hop_routes,
        dest_routes,
    })
}

fn build_withdraw_only_flex_plan(fa: &FlexAlgoDef) -> Result<FlexDataplanePlan, String> {
    let (block_addr, block_len) = format_v6_block_32(&fa.ula_prefix)?;
    let pref = 110u32.saturating_add((fa.algo.saturating_sub(128)) as u32);
    Ok(FlexDataplanePlan {
        algo: fa.algo,
        rule: (pref, block_addr, block_len, fa.table_id, fa.route_proto),
        unreachable_guard: DesiredV6Route {
            table_id: fa.table_id,
            dst: block_addr,
            prefix_len: block_len,
            proto: fa.route_proto,
            action: RouteActionV6::Unreachable,
            oif_name: None,
            gateway: None,
            mtu: None,
            metric: Some(4096),
            nexthop_id: None,
            encap: EncapSpecV6::None,
        },
        local_sids: Vec::new(),
        plr_first_hop_routes: Vec::new(),
        dest_routes: Vec::new(),
    })
}

/// Computes existing protocol-owned IPv6 routes in `existing` that are no longer part of `plan`
/// (preserving `unreachable_guard`, `local_sids`, `plr_first_hop_routes`, and `dest_routes`).
pub(crate) fn compute_stale_v6_keys(
    plan: &FlexDataplanePlan,
    existing: &BTreeMap<RouteKeyV6, ObservedV6Route>,
) -> Vec<(RouteKeyV6, u8, Option<u32>)> {
    let mut desired_keys = BTreeSet::new();
    for route in std::iter::once(&plan.unreachable_guard)
        .chain(plan.local_sids.iter())
        .chain(plan.plr_first_hop_routes.iter())
        .chain(plan.dest_routes.iter())
    {
        desired_keys.insert(RouteKeyV6 {
            table_id: route.table_id,
            dst: route.dst,
            prefix_len: route.prefix_len,
        });
    }
    existing
        .iter()
        .filter(|(k, _)| !desired_keys.contains(*k))
        .map(|(k, obs)| (k.clone(), obs.scope, obs.metric))
        .collect()
}

/// What a restarted node knows about its neighbors and the mesh, for [`FlexRetainHops`].
pub(crate) struct RetainInputs<'a> {
    pub(crate) lsa_db: &'a LsaDb,
    pub(crate) down_peers: &'a BTreeSet<NodeId>,
    pub(crate) down_tx: &'a BTreeSet<(NodeId, TransportId)>,
    pub(crate) incoming: &'a BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    /// Covers the first long-silent timeout after startup, when a neighbor not yet heard, or
    /// whose LSA still says it cannot hear us, is not yet known to be down.
    pub(crate) listening: bool,
    /// Active nodes of the signed registry; `None` with identity off.
    pub(crate) members: Option<BTreeSet<NodeId>>,
}

/// Next hops a Flex route installed before a restart may keep while state is re-learned. Built
/// per algo from the configured adjacencies that are up and pass its FAD, in the two shapes
/// `plain_peer_route` writes, so a removed, re-addressed, excluded or down neighbor never
/// qualifies. Neither does a destination outside the registry.
#[derive(Debug, Default)]
pub(crate) struct FlexRetainHops {
    /// `(oif ifindex, gateway)`
    direct: BTreeSet<(u32, Option<Ipv6Addr>)>,
    /// Peers routed through their per-peer nexthop object.
    via_nexthop: BTreeSet<NodeId>,
    members: Option<BTreeSet<NodeId>>,
}

impl FlexRetainHops {
    fn new(
        cfg: &AgentConfig,
        fad: &FlexAlgoDef,
        known: &RetainInputs<'_>,
        resolve_ifindex: impl Fn(&str) -> Option<u32>,
    ) -> Self {
        let mut hops = Self {
            members: known.members.clone(),
            ..Self::default()
        };
        for adj in &cfg.probe.adjacencies {
            let peer = adj.peer_id;
            let multi =
                adj.has_extra_transports() && adj.transport_mode != TransportMode::PrimaryOnly;
            // The configured MTU is the best the link can do: the verified one is not known yet.
            let link = EdgeFlexMeta {
                owner: cfg.probe.node_id,
                affinity_bits: adj.affinity_bits,
                srlg_ids: adj.srlg_ids.clone(),
                quantized_delay_ms: 0.0,
                loss_ratio: 0.0,
                rtt_ms: 0.0,
                effective_mtu: if multi {
                    adj.resolved_transports()
                        .iter()
                        .map(|t| t.configured_mtu)
                        .min()
                        .unwrap_or(adj.configured_mtu)
                } else {
                    adj.configured_mtu
                },
            };
            // A peer reporting IFACE_DOWN is already in `down_peers`.
            let cannot_hear_us = !known.listening
                && known
                    .lsa_db
                    .latest_entry(peer, cfg.probe.node_id)
                    .is_some_and(|e| (e.flags & LSA_FLAG_LINK_DOWN) != 0);
            if known.down_peers.contains(&peer) || cannot_hear_us || !link.passes_constraints(fad) {
                continue;
            }
            let up = |tid: TransportId| {
                !known.down_tx.contains(&(peer, tid))
                    && match known.incoming.get(&(peer, tid)) {
                        Some(st) if st.rx_count > 0 => !st.link_down,
                        _ => known.listening,
                    }
            };
            if multi {
                if adj.resolved_transports().iter().any(|t| up(t.id)) {
                    hops.via_nexthop.insert(peer);
                }
            } else if up(TransportId::PRIMARY) {
                if let Some(oif) = resolve_ifindex(&adj.iface) {
                    hops.direct.insert((oif, adj.remote_addr6));
                }
            }
        }
        hops
    }

    /// Only a plain unicast `/48` of a registry member through a live hop: carriers, encapsulated
    /// routes and SIDs are never retained.
    fn retains(&self, obs: &ObservedV6Route) -> bool {
        // `flex_node_locator_48` puts the node id right after the /32 block.
        let member = self
            .members
            .as_ref()
            .is_none_or(|m| NodeId::new(obs.key.dst.segments()[2]).is_ok_and(|n| m.contains(&n)));
        member
            && obs.key.prefix_len == 48
            && obs.rtm_type == RTN_UNICAST
            && obs.encap_type.is_none()
            && match obs.nexthop_id {
                Some(id) => self
                    .via_nexthop
                    .iter()
                    .any(|&peer| peer_nexthop_id(obs.proto, peer) == id),
                None => self.direct.contains(&(obs.oif_index, obs.gateway)),
            }
    }
}

/// The stale routes to withdraw now. `retain` is set during the restart grace.
fn stale_v6_to_withdraw(
    plan: &FlexDataplanePlan,
    existing: &BTreeMap<RouteKeyV6, ObservedV6Route>,
    retain: Option<&FlexRetainHops>,
) -> Vec<(RouteKeyV6, u8, Option<u32>)> {
    let mut stale = compute_stale_v6_keys(plan, existing);
    if let Some(hops) = retain {
        stale.retain(|(key, _, _)| !existing.get(key).is_some_and(|obs| hops.retains(obs)));
    }
    stale
}

fn matches_existing_v6_with_oif<F>(
    route: &DesiredV6Route,
    existing: &BTreeMap<RouteKeyV6, ObservedV6Route>,
    resolve_oif: F,
) -> bool
where
    F: FnOnce(&str) -> Result<u32, String>,
{
    let expected_oif = match route.oif_name.as_deref() {
        Some(name) => match resolve_oif(name) {
            Ok(idx) => Some(idx),
            Err(_) => return false,
        },
        None => None,
    };
    veer_dataplane::check_observed_v6_route(route, expected_oif, existing).is_ok()
}

/// Applies ordered Flex-Algo plans using strict 2PC (`install_v6_route` + `verify_v6_route`),
/// then withdraws stale routes no longer present in the plan while keeping `unreachable_guard`.
/// An algo with a `retain` entry does not withdraw its live plain `/48`s yet (restart grace).
/// Dumps each table once to skip unchanged routes (avoids fib6 sernum churn, Opus P1-5).
/// Fails closed: if ANY `plr_first_hop_routes` entry fails, skips `dest_routes` and withdrawal (Opus P0-3).
/// Returns `(total_errors, algos_installed_cleanly)` so Flex L2 services require verified algo install (`P2-9`).
pub(crate) fn apply_flex_plans(
    programmer: &mut NetnsRouteProgrammer,
    plans: &[Arc<FlexDataplanePlan>],
    retain: Option<&BTreeMap<u8, FlexRetainHops>>,
) -> (u64, BTreeSet<u8>) {
    let mut errs = 0u64;
    let mut ok_algos = BTreeSet::new();
    for plan in plans {
        let mut plan_errs = 0u64;
        let (pref, prefix, plen, tid, proto) = plan.rule;
        if let Err(e) = programmer.ensure_v6_table_rule(pref, prefix, plen, tid, proto) {
            errs += 1;
            eprintln!("WARN flex rule {prefix}/{plen} -> table {tid} proto {proto}: {e}");
            continue;
        }
        let existing_res = programmer.dump_v6_routes(proto, Some(tid));
        let existing_ok = existing_res.is_ok();
        let existing = existing_res.unwrap_or_default();
        let mut step_a_ok = true;
        let mut step_a_installed: Vec<DesiredV6Route> = Vec::new();
        for route in std::iter::once(&plan.unreachable_guard)
            .chain(plan.local_sids.iter())
            .chain(plan.plr_first_hop_routes.iter())
        {
            if matches_existing_v6_with_oif(route, &existing, |n| programmer.ifindex(n)) {
                continue;
            }
            if let Err(e) = programmer.install_v6_route(route) {
                errs += 1;
                plan_errs += 1;
                step_a_ok = false;
                eprintln!(
                    "WARN flex install {:?}/{}: {e}",
                    route.dst, route.prefix_len
                );
                continue;
            }
            step_a_installed.push(route.clone());
        }
        if !step_a_installed.is_empty() {
            for (route, res) in step_a_installed
                .iter()
                .zip(programmer.verify_v6_routes_batch(&step_a_installed))
            {
                if let Err(ve) = res {
                    errs += 1;
                    plan_errs += 1;
                    step_a_ok = false;
                    eprintln!(
                        "WARN flex verify {:?}/{}: {ve}",
                        route.dst, route.prefix_len
                    );
                }
            }
        }
        if !step_a_ok {
            continue;
        }
        let mut step_b_installed: Vec<DesiredV6Route> = Vec::new();
        for route in &plan.dest_routes {
            if matches_existing_v6_with_oif(route, &existing, |n| programmer.ifindex(n)) {
                continue;
            }
            if let Err(e) = programmer.install_v6_route(route) {
                errs += 1;
                plan_errs += 1;
                eprintln!(
                    "WARN flex install {:?}/{}: {e}",
                    route.dst, route.prefix_len
                );
                continue;
            }
            step_b_installed.push(route.clone());
        }
        if !step_b_installed.is_empty() {
            for (route, res) in step_b_installed
                .iter()
                .zip(programmer.verify_v6_routes_batch(&step_b_installed))
            {
                if let Err(ve) = res {
                    errs += 1;
                    plan_errs += 1;
                    eprintln!(
                        "WARN flex verify {:?}/{}: {ve}",
                        route.dst, route.prefix_len
                    );
                }
            }
        }
        if existing_ok {
            let retain = retain.and_then(|r| r.get(&plan.algo));
            for (stale_key, scope, metric) in stale_v6_to_withdraw(plan, &existing, retain) {
                if let Err(e) =
                    programmer.delete_v6_route_with_metric(&stale_key, proto, scope, metric)
                {
                    errs += 1;
                    plan_errs += 1;
                    eprintln!(
                        "WARN flex withdraw {:?}/{}: {e}",
                        stale_key.dst, stale_key.prefix_len
                    );
                }
            }
        }
        if plan_errs == 0 {
            ok_algos.insert(plan.algo);
        }
    }
    (errs, ok_algos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::{AdjConfig, EdgeLsaEntry, EdgeLsaPacket, ProbeConfig};

    fn mk_obs(loss: f64) -> DirectedObservation {
        DirectedObservation {
            raw_offset_ns: 0,
            baseline_offset_ns: 0,
            p95_offset_ns: 0,
            jitter_ms: 0.1,
            loss_short: loss,
            loss_long: loss,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        }
    }

    fn mk_cfg(flex_algos: Vec<FlexAlgoDef>) -> AgentConfig {
        let raw = r#"{
            "probe": {
                "node_id": 1,
                "node_name": "n1",
                "netns": "srv6-lab-fa",
                "metrics_bind": "127.0.0.1:19186",
                "psk_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            }
        }"#;
        let mut cfg: AgentConfig = serde_json::from_str(raw).unwrap();
        cfg.flex_algos = flex_algos;
        cfg.probe.adjacencies = vec![
            AdjConfig {
                peer_id: NodeId::new(2).unwrap(),
                peer_name: "n2".to_string(),
                iface: "veth-n2".to_string(),
                local_addr: "10.98.12.1".parse().unwrap(),
                remote_addr: "10.98.12.2".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1500,
                capacity_mbps: 100.0,
                affinity_bits: 0,
                srlg_ids: Vec::new(),
                local_addr6: Some("fd7e:7e8f::1".parse().unwrap()),
                remote_addr6: Some("fd7e:7e8f::2".parse().unwrap()),
                wg_public_key: None,
                peer_nat_role: veer_common::NatRole::Disabled,
                transport_mode: veer_common::TransportMode::PrimaryOnly,
                underlay: veer_common::UnderlayFamily::Unknown,
                bias_ms: 0.0,
                transports: Vec::new(),
            },
            AdjConfig {
                peer_id: NodeId::new(3).unwrap(),
                peer_name: "n3".to_string(),
                iface: "veth-n3".to_string(),
                local_addr: "10.98.13.1".parse().unwrap(),
                remote_addr: "10.98.13.3".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1500,
                capacity_mbps: 100.0,
                affinity_bits: 0,
                srlg_ids: Vec::new(),
                local_addr6: Some("fd7e:7e8f::1".parse().unwrap()),
                remote_addr6: Some("fd7e:7e8f::3".parse().unwrap()),
                wg_public_key: None,
                peer_nat_role: veer_common::NatRole::Disabled,
                transport_mode: veer_common::TransportMode::PrimaryOnly,
                underlay: veer_common::UnderlayFamily::Unknown,
                bias_ms: 0.0,
                transports: Vec::new(),
            },
        ];
        let _ = ProbeConfig::from_file;
        cfg
    }

    fn mk_fad() -> FlexAlgoDef {
        FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        }
    }

    #[test]
    fn delay_quantizer_hysteresis_suppresses_jitter() {
        let mut q = DelayQuantizer::default();
        let n2 = NodeId::new(2).unwrap();
        assert_eq!(q.update(n2, 10_000), (10_000, true));
        assert_eq!(q.update(n2, 10_150), (10_000, false));
        assert_eq!(q.update(n2, 10_400), (10_500, true));
        assert_eq!(q.update(n2, 10_350), (10_500, false));
    }

    #[test]
    fn delay_on_a_bucket_edge_does_not_flip_the_advertised_value() {
        let mut q = DelayQuantizer::default();
        let n2 = NodeId::new(2).unwrap();
        assert_eq!(q.update(n2, 10_000), (10_000, true));
        for raw in [10_249, 10_251, 10_249, 10_251] {
            assert_eq!(q.update(n2, raw), (10_000, false), "raw {raw}");
        }
        // The same edge is quiet when approached from the upper bucket.
        assert_eq!(q.update(n2, 10_400), (10_500, true));
        for raw in [10_251, 10_249, 10_251] {
            assert_eq!(q.update(n2, raw), (10_500, false), "raw {raw}");
        }
    }

    #[test]
    fn fail_closed_excludes_edges_missing_edge_attr() {
        let fad = mk_fad();
        let cfg = mk_cfg(vec![fad.clone()]);
        let rt = FlexAlgoRuntime::new(&cfg);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut obs = BTreeMap::new();
        obs.insert(EdgeKey::new(n1, n2), mk_obs(0.0));
        obs.insert(EdgeKey::new(n2, n3), mk_obs(0.0)); // missing owner EdgeAttr from n2!
        let rtts = BTreeMap::new();
        let down = BTreeSet::new();
        let lsa_db = LsaDb::new(10);
        let input = rt.build_flex_graph_input(&cfg, &lsa_db, &obs, &rtts, &down, &fad);
        assert!(input.edges.contains_key(&EdgeKey::new(n1, n2)));
        assert!(!input.edges.contains_key(&EdgeKey::new(n2, n3)));
    }

    #[test]
    fn capability_gate_blocks_dataplane_with_v01_peer() {
        let fad = mk_fad();
        let cfg = mk_cfg(vec![fad.clone()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::new(10);
        let n2 = NodeId::new(2).unwrap();
        // Remote v0.1 LSA (caps = 0)
        assert!(lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: 0,
                entries: vec![EdgeLsaEntry {
                    peer_id: NodeId::new(1).unwrap(),
                    flags: 0,
                    peer_epoch: 1,
                    raw_offset_ns: 0,
                    baseline_offset_ns: 0,
                    p95_offset_ns: 0,
                    jitter_us: 0,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 1000,
                    residual_mbps_x10: 1000,
                    effective_mtu: 1500,
                    attr_gen16: 0,
                    indep_rtt_us: 10_000,
                }],
            },
            0,
        ));
        let (plans, snaps) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
        );
        assert!(plans.is_empty());
        assert_eq!(snaps.len(), 1);
        assert!(!snaps[0].capability_ready);
    }

    #[test]
    fn plr_plan_orders_failed_neighbor_48_before_encap_and_never_touches_main() {
        let fad = mk_fad();
        let cfg = mk_cfg(vec![fad.clone()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        rt.quantizer.update(n2, 5_000);
        rt.quantizer.update(n3, 15_000);
        for origin in [n2, n3] {
            rt.adverts.accept(
                origin,
                fad.algo,
                1,
                1,
                FlexAlgoAdvert {
                    origin,
                    algo: fad.algo,
                    participating: true,
                    priority: 128,
                    fad_digest: fad.digest(),
                },
                0,
            );
        }
        // Triangle 1-2-3 with owner-quantized EdgeAttrs from n2 and n3.
        for (o, p, d) in [
            (n2, n1, 5_000),
            (n2, n3, 5_000),
            (n3, n1, 15_000),
            (n3, n2, 5_000),
        ] {
            rt.edge_attrs.accept(
                o,
                p,
                1,
                1,
                EdgeAttrEntry {
                    peer_id: p,
                    attr_gen16: 1,
                    affinity_bits: 0,
                    quantized_delay_us: d,
                    srlg_ids: Vec::new(),
                },
                0,
            );
        }
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for (a, b, r) in [
            (n1, n2, 10_000_000),
            (n2, n1, 10_000_000),
            (n1, n3, 30_000_000),
            (n3, n1, 30_000_000),
            (n2, n3, 10_000_000),
            (n3, n2, 10_000_000),
        ] {
            obs.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts.insert(EdgeKey::new(a, b), r);
        }
        let lsa_db = LsaDb::new(10); // No remote LSAs -> cap_ready = true
        let _ = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
        );
        rt.on_neighbor_down(&cfg, n2, 2);
        let (plans, snaps) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            2,
        );
        assert!(snaps[0].plr_hold_active);
        assert_eq!(plans.len(), 1);
        let hold_s = cfg.flex_algos[0].plr_hold_s;
        assert_eq!(rt.plr_held_neighbors(2), BTreeSet::from([n2]));
        assert!(rt.plr_held_neighbors(2 + hold_s).is_empty());
        assert_eq!(plans[0].unreachable_guard.table_id, 1601);
        assert_eq!(plans[0].unreachable_guard.proto, 201);
        assert_eq!(plans[0].plr_first_hop_routes.len(), 1);
        assert_eq!(plans[0].plr_first_hop_routes[0].table_id, 1601);
        assert_eq!(plans[0].plr_first_hop_routes[0].proto, 201);
        assert_eq!(
            plans[0].plr_first_hop_routes[0].dst,
            "fd7e:7e80:2::".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(plans[0].plr_first_hop_routes[0].encap, EncapSpecV6::None);
    }

    /// The netns lab graph seen from node 1: (a, b, delay_us), symmetric.
    const LAB_LINKS: &[(u16, u16, i32)] = &[
        (1, 2, 2_000),
        (1, 3, 2_000),
        (2, 3, 40_000),
        (2, 4, 2_000),
        (3, 5, 15_000),
        (4, 5, 15_000),
    ];

    struct Plr {
        cfg: AgentConfig,
        rt: FlexAlgoRuntime,
        obs: BTreeMap<EdgeKey, DirectedObservation>,
        rtts: BTreeMap<EdgeKey, i64>,
        down: BTreeSet<NodeId>,
    }

    impl Plr {
        fn new(fad: FlexAlgoDef, links: &[(u16, u16, i32)]) -> Self {
            let n = |v| NodeId::new(v).unwrap();
            let cfg = mk_cfg(vec![fad.clone()]);
            let mut rt = FlexAlgoRuntime::new(&cfg);
            let mut attrs: BTreeMap<NodeId, Vec<(NodeId, i32)>> = BTreeMap::new();
            let mut obs = BTreeMap::new();
            let mut rtts = BTreeMap::new();
            for &(a, b, d) in links {
                for (x, y) in [(n(a), n(b)), (n(b), n(a))] {
                    obs.insert(EdgeKey::new(x, y), mk_obs(0.0));
                    rtts.insert(EdgeKey::new(x, y), i64::from(d) * 2_000);
                    if x == n(1) {
                        rt.quantizer.update(y, d);
                    } else {
                        attrs.entry(x).or_default().push((y, d));
                    }
                }
            }
            for (origin, edges) in attrs {
                rt.adverts.accept(
                    origin,
                    fad.algo,
                    1,
                    1,
                    FlexAlgoAdvert {
                        origin,
                        algo: fad.algo,
                        participating: true,
                        priority: 128,
                        fad_digest: fad.digest(),
                    },
                    0,
                );
                for (peer_id, d) in edges {
                    rt.edge_attrs.accept(
                        origin,
                        peer_id,
                        1,
                        1,
                        EdgeAttrEntry {
                            peer_id,
                            attr_gen16: 1,
                            affinity_bits: 0,
                            quantized_delay_us: d,
                            srlg_ids: Vec::new(),
                        },
                        0,
                    );
                }
            }
            Self {
                cfg,
                rt,
                obs,
                rtts,
                down: BTreeSet::new(),
            }
        }

        fn plan(&mut self, mono_s: u64) -> Arc<FlexDataplanePlan> {
            let lsa_db = LsaDb::new(10);
            let (mut plans, _) = self.rt.recompute_and_plan(
                &self.cfg,
                &lsa_db,
                &self.obs,
                &self.rtts,
                &self.down,
                &BTreeMap::new(),
                mono_s,
            );
            plans.remove(0)
        }

        /// Converge, lose the adjacency to `peer`, and return the in-hold plan.
        fn fail(&mut self, peer: u16) -> Arc<FlexDataplanePlan> {
            let peer = NodeId::new(peer).unwrap();
            self.plan(1);
            self.rt.on_neighbor_down(&self.cfg, peer, 2);
            self.down.insert(peer);
            self.plan(2)
        }

        fn add_adj(&mut self, peer: u16) {
            let mut adj = self.cfg.probe.adjacencies[1].clone();
            adj.peer_id = NodeId::new(peer).unwrap();
            adj.iface = format!("veth-n{peer}");
            adj.remote_addr6 = Some(format!("fd7e:7e8f::{peer:x}").parse().unwrap());
            self.cfg.probe.adjacencies.push(adj);
        }

        /// Lose neighbor 2, then neighbor 3 while the hold on 2 is still active.
        fn fail_2_then_3(&mut self) -> Arc<FlexDataplanePlan> {
            self.fail(2);
            let n3 = NodeId::new(3).unwrap();
            self.rt.on_neighbor_down(&self.cfg, n3, 3);
            self.down.insert(n3);
            self.plan(3)
        }

        /// Plan `fa` from a hand-built hold on node 2 whose `(2, 2)` repair uses `segments`.
        fn plan_with_repair(
            &mut self,
            fa: &FlexAlgoDef,
            segments: Vec<RepairSegment>,
        ) -> FlexDataplanePlan {
            let n = |v| NodeId::new(v).unwrap();
            self.plan(1);
            let table = Rc::clone(&self.rt.tables[&fa.algo]);
            let mut rep = mk_protected(segments);
            rep.dst = n(2);
            rep.first_hop = Some(n(3));
            let hold = PlrHoldState {
                failed_nh: n(2),
                entered_mono_s: 2,
                hold_s: 3,
                seq: 0,
                frozen_table: Rc::clone(&table),
                frozen_repairs: BTreeMap::from([((n(2), n(2)), rep)]),
            };
            let adj_map = self
                .cfg
                .probe
                .adjacencies
                .iter()
                .map(|a| (a.peer_id, a))
                .collect();
            build_flex_plan(
                &self.cfg,
                fa,
                &table,
                &BTreeMap::new(),
                &[&hold],
                &adj_map,
                &BTreeMap::new(),
                Some(&UaTable::default()),
            )
            .unwrap()
        }
    }

    impl Plr {
        /// Plan from hand-built holds on `held`; the first one carries a `(2, 4)` repair via
        /// `first_hop` using `segments`, so node 4 is handled by Step B.
        fn plan_with_step_b(
            &mut self,
            held: &[u16],
            first_hop: u16,
            segments: Vec<RepairSegment>,
        ) -> FlexDataplanePlan {
            let n = |v| NodeId::new(v).unwrap();
            let fa = self.cfg.flex_algos[0].clone();
            self.plan(1);
            let table = Rc::clone(&self.rt.tables[&fa.algo]);
            let mut rep = mk_protected(segments);
            rep.dst = n(4);
            rep.first_hop = Some(n(first_hop));
            let mut holds: Vec<PlrHoldState> = held
                .iter()
                .map(|&h| PlrHoldState {
                    failed_nh: n(h),
                    entered_mono_s: 2,
                    hold_s: 3,
                    seq: 0,
                    frozen_table: Rc::clone(&table),
                    frozen_repairs: BTreeMap::new(),
                })
                .collect();
            let failed = holds[0].failed_nh;
            holds[0].frozen_repairs.insert((failed, n(4)), rep);
            let refs: Vec<&PlrHoldState> = holds.iter().collect();
            let adj_map = self
                .cfg
                .probe
                .adjacencies
                .iter()
                .map(|a| (a.peer_id, a))
                .collect();
            build_flex_plan(
                &self.cfg,
                &fa,
                &table,
                &BTreeMap::new(),
                &refs,
                &adj_map,
                &BTreeMap::new(),
                None,
            )
            .unwrap()
        }
    }

    /// Node 1's recompute as the runtime feeds it while probes from node 2 are silent: the local
    /// `2 -> 1` observation is `link_down` and node 2 is in the down set, whether or not the flag
    /// was originated.
    fn recompute_with_silent_2(net: &mut Plr, advertised: &[u16], hard: &[u16], mono_s: u64) {
        let n = |v| NodeId::new(v).unwrap();
        let ids = |v: &[u16]| v.iter().map(|&i| n(i)).collect::<BTreeSet<_>>();
        let mut obs = net.obs.clone();
        obs.get_mut(&EdgeKey::new(n(2), n(1))).unwrap().link_down = true;
        let silent = ids(&[2]);
        let (advertised, hard) = (ids(advertised), ids(hard));
        let sets = FlexLinkSets {
            silent_down: &silent,
            advertised_silent: &advertised,
            hard_down: &hard,
            all_down: &silent,
        };
        let (down, obs) = flex_link_view(n(1), sets, &obs);
        net.rt.recompute_and_plan(
            &net.cfg,
            &LsaDb::new(10),
            &obs,
            &net.rtts,
            &down,
            &BTreeMap::new(),
            mono_s,
        );
    }

    /// 1-2 and 1-3 are short, 2-3 is long: node 3 reaches node 2 through node 1.
    const TRIANGLE: &[(u16, u16, i32)] = &[(1, 2, 2_000), (1, 3, 2_000), (2, 3, 40_000)];

    fn next_hops(table: &FlexAlgoTable, from: u16, to: u16) -> Vec<u16> {
        let n = |v| NodeId::new(v).unwrap();
        table
            .ecmp_next_hops(n(from), n(to))
            .iter()
            .map(|h| h.get())
            .collect()
    }

    fn node1_next_hops_to_2(net: &Plr) -> Vec<u16> {
        next_hops(&net.rt.tables[&128], 1, 2)
    }

    #[test]
    fn withheld_silent_peer_keeps_the_next_hop_the_other_nodes_assume() {
        let mut net = Plr::new(mk_fad(), TRIANGLE);
        net.plan(1);
        // Node 3 never got the flag: it solves the unflagged graph and sends node 2 to node 1.
        let fad = mk_fad();
        let input = net.rt.build_flex_graph_input(
            &net.cfg,
            &LsaDb::new(10),
            &net.obs,
            &net.rtts,
            &BTreeSet::new(),
            &fad,
        );
        let n3 = NodeId::new(3).unwrap();
        let at_3 =
            compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(n3), false).unwrap();
        assert_eq!(next_hops(&at_3, 3, 2), vec![1]);

        recompute_with_silent_2(&mut net, &[], &[], 2);
        assert_eq!(
            node1_next_hops_to_2(&net),
            vec![2],
            "1 and 3 would loop traffic for node 2"
        );
    }

    #[test]
    fn flex_view_without_withheld_peers_is_the_local_view() {
        let net = Plr::new(mk_fad(), TRIANGLE);
        let n = |v| NodeId::new(v).unwrap();
        let none = BTreeSet::new();
        let silent = BTreeSet::from([n(2)]);
        for (silent, advertised, hard) in [
            (&none, &none, &none),
            (&silent, &silent, &none),
            (&silent, &none, &silent),
        ] {
            let sets = FlexLinkSets {
                silent_down: silent,
                advertised_silent: advertised,
                hard_down: hard,
                all_down: silent,
            };
            let (down, obs) = flex_link_view(n(1), sets, &net.obs);
            assert!(matches!(down, Cow::Borrowed(d) if std::ptr::eq(d, silent)));
            assert!(matches!(obs, Cow::Borrowed(o) if std::ptr::eq(o, &net.obs)));
        }
    }

    #[test]
    fn hard_down_peer_stays_down_for_flex() {
        let mut net = Plr::new(mk_fad(), TRIANGLE);
        recompute_with_silent_2(&mut net, &[], &[2], 1);
        assert_eq!(node1_next_hops_to_2(&net), vec![3]);
    }

    #[test]
    fn flex_drops_the_edge_once_the_withheld_flag_is_advertised() {
        let mut net = Plr::new(mk_fad(), TRIANGLE);
        recompute_with_silent_2(&mut net, &[], &[], 1);
        assert_eq!(node1_next_hops_to_2(&net), vec![2]);
        recompute_with_silent_2(&mut net, &[2], &[], 2);
        assert_eq!(node1_next_hops_to_2(&net), vec![3]);
    }

    #[test]
    fn a_change_of_the_withheld_set_misses_the_flex_memo() {
        let mut net = Plr::new(mk_fad(), TRIANGLE);
        recompute_with_silent_2(&mut net, &[], &[], 1);
        let misses = net.rt.memo_misses;
        recompute_with_silent_2(&mut net, &[], &[], 2);
        assert_eq!(net.rt.memo_misses, misses, "same withheld set");
        recompute_with_silent_2(&mut net, &[2], &[], 3);
        assert_eq!(net.rt.memo_misses, misses + 1);
        recompute_with_silent_2(&mut net, &[], &[], 4);
        assert_eq!(net.rt.memo_misses, misses + 2);
    }

    fn plan_after_loss(
        net: &mut Plr,
        iface_down: &[u16],
        silent: &[u16],
        mono_s: u64,
    ) -> Arc<FlexDataplanePlan> {
        let ids = |v: &[u16]| {
            v.iter()
                .map(|&i| NodeId::new(i).unwrap())
                .collect::<BTreeSet<_>>()
        };
        let (iface_down, silent) = (ids(iface_down), ids(silent));
        let all_down: BTreeSet<NodeId> = iface_down.union(&silent).copied().collect();
        // The inputs of the last tick, taken while every link was still up.
        let inputs = FlexTickInputs {
            observations: Arc::new(net.obs.clone()),
            indep_rtts: Arc::new(net.rtts.clone()),
            use_spt_dag: false,
        };
        let sets = FlexLinkSets {
            silent_down: &silent,
            advertised_silent: &silent,
            hard_down: &iface_down,
            all_down: &all_down,
        };
        let (mut plans, _) = net.rt.plan_current_view(
            &net.cfg,
            &LsaDb::new(10),
            &inputs,
            &iface_down,
            sets,
            &BTreeMap::new(),
            mono_s,
            None,
        );
        plans.remove(0)
    }

    #[test]
    fn a_locally_detected_loss_is_planned_as_the_next_tick_would() {
        for (iface_down, silent) in [(&[2u16][..], &[][..]), (&[][..], &[2u16][..])] {
            let n = |v| NodeId::new(v).unwrap();
            let mut fast = Plr::new(mk_fad(), LAB_LINKS);
            fast.plan(1);
            assert!(fast.rt.on_neighbor_down(&fast.cfg, n(2), 2));
            let now = plan_after_loss(&mut fast, iface_down, silent, 2);

            let mut tick = Plr::new(mk_fad(), LAB_LINKS);
            tick.plan(1);
            tick.rt.on_neighbor_down(&tick.cfg, n(2), 2);
            tick.obs
                .get_mut(&EdgeKey::new(n(2), n(1)))
                .unwrap()
                .link_down = true;
            tick.down.insert(n(2));
            let next = tick.plan(3);

            assert!(!now.plr_first_hop_routes.is_empty());
            assert_eq!(now.plr_first_hop_routes, next.plr_first_hop_routes);
            assert_eq!(now.dest_routes, next.dest_routes);
            assert!(!fast.rt.on_neighbor_down(&fast.cfg, n(2), 3));
        }
    }

    #[test]
    fn tick_observations_are_restamped_only_where_a_local_link_changed() {
        let mut net = Plr::new(mk_fad(), TRIANGLE);
        let n = |v| NodeId::new(v).unwrap();
        let none = BTreeSet::new();
        let two = BTreeSet::from([n(2)]);
        assert!(matches!(
            restamp_local_links(&net.cfg, &none, &none, &net.obs),
            Cow::Borrowed(_)
        ));
        let lost = restamp_local_links(&net.cfg, &two, &none, &net.obs);
        assert!(lost[&EdgeKey::new(n(2), n(1))].link_down);
        assert!(!lost[&EdgeKey::new(n(3), n(1))].link_down);
        // A neighbor that came back since the tick is up again.
        net.obs
            .get_mut(&EdgeKey::new(n(3), n(1)))
            .unwrap()
            .link_down = true;
        let back = restamp_local_links(&net.cfg, &two, &none, &net.obs);
        assert!(!back[&EdgeKey::new(n(3), n(1))].link_down);
    }

    fn route<'a>(routes: &'a [DesiredV6Route], dst: &str, len: u8) -> Option<&'a DesiredV6Route> {
        let dst: std::net::Ipv6Addr = dst.parse().unwrap();
        routes.iter().find(|r| r.dst == dst && r.prefix_len == len)
    }

    fn assert_plain_48_only(plan: &FlexDataplanePlan) {
        let r48 = route(&plan.plr_first_hop_routes, "fd7e:7e80:2::", 48).expect("plain /48");
        assert_eq!(r48.encap, EncapSpecV6::None);
        assert!(route(&plan.plr_first_hop_routes, "fd7e:7e80:2::", 64).is_none());
        assert!(route(&plan.dest_routes, "fd7e:7e80:2::", 64).is_none());
    }

    #[test]
    fn plr_step_a_protected_repair_adds_native_locator_carrier() {
        let mut t = Plr::new(mk_fad(), LAB_LINKS);
        let plan = t.fail(2);
        // SID-addressed traffic keeps the plain /48 (no double encap).
        assert_eq!(plan.plr_first_hop_routes.len(), 1);
        let r48 = &plan.plr_first_hop_routes[0];
        assert_eq!((r48.prefix_len, &r48.encap), (48, &EncapSpecV6::None));
        assert_eq!(r48.oif_name.as_deref(), Some("veth-n3"));
        assert!(route(&plan.dest_routes, "fd7e:7e80:2::", 48).is_none());
        // Native locator traffic gets the carrier, in the encap (Step B) phase.
        let r64 = route(&plan.dest_routes, "fd7e:7e80:2::", 64).expect("native /64 carrier");
        assert_eq!(
            r64.encap,
            EncapSpecV6::Seg6 {
                reduced: true,
                segs: vec!["fd7e:7e80:5:2:d010::".parse().unwrap()],
            }
        );
        assert_eq!(r64.oif_name.as_deref(), Some(t.cfg.sr_dev.as_str()));
        assert_eq!(r64.gateway, None);
        assert_eq!(r64.mtu, Some(1500 - 40 + 64));
        assert_eq!(
            (r64.table_id, r64.proto, r64.metric),
            (1601, 201, Some(256))
        );
    }

    #[test]
    fn plr_hold_expiry_withdraws_native_carrier() {
        let mut t = Plr::new(mk_fad(), LAB_LINKS);
        let held = t.fail(2);
        let existing: BTreeMap<RouteKeyV6, ObservedV6Route> = held
            .plr_first_hop_routes
            .iter()
            .chain(held.dest_routes.iter())
            .map(|r| {
                let key = RouteKeyV6 {
                    table_id: r.table_id,
                    dst: r.dst,
                    prefix_len: r.prefix_len,
                };
                let obs = ObservedV6Route {
                    key: key.clone(),
                    proto: r.proto,
                    rtm_type: 1,
                    scope: 0,
                    oif_index: 0,
                    gateway: None,
                    mtu: None,
                    metric: None,
                    nexthop_id: None,
                    encap_type: matches!(r.encap, EncapSpecV6::Seg6 { .. }).then_some(5),
                    seg6_mode: None,
                    seg6_segs: Vec::new(),
                    seg6_local: None,
                };
                (key, obs)
            })
            .collect();
        let after = t.plan(10);
        let stale = compute_stale_v6_keys(&after, &existing);
        let dst: std::net::Ipv6Addr = "fd7e:7e80:2::".parse().unwrap();
        assert!(stale
            .iter()
            .any(|(k, _, _)| k.dst == dst && k.prefix_len == 64));
        assert!(!stale
            .iter()
            .any(|(k, _, _)| k.dst == dst && k.prefix_len == 48));
        // Every encap route from the hold is withdrawn, not left behind or replaced in place.
        let encap: Vec<&RouteKeyV6> = existing
            .values()
            .filter(|o| o.encap_type.is_some())
            .map(|o| &o.key)
            .collect();
        assert_eq!(encap.len(), 2, "carriers for nodes 2 and 4: {encap:?}");
        assert!(encap
            .iter()
            .all(|key| stale.iter().any(|(k, _, _)| k == *key)));
    }

    #[test]
    fn plr_native_carrier_not_emitted_in_vrf_mode() {
        let mut fad = mk_fad();
        fad.flex_vrf_table = Some(100);
        assert_plain_48_only(&Plr::new(fad, LAB_LINKS).fail(2));
    }

    #[test]
    fn plr_native_carrier_requires_encodable_repair() {
        let n = |v| NodeId::new(v).unwrap();
        let mut fa = mk_fad();
        let segments = vec![
            RepairSegment::NodeSid(n(5)),
            RepairSegment::AdjSid(n(5), n(4)),
        ];
        let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_repair(&fa, segments.clone());
        assert!(route(&plan.dest_routes, "fd7e:7e80:2::", 64).is_some());
        // Local-index uA with an empty table: the AdjSid cannot be encoded.
        fa.ua_alloc = Some(UaAlloc::LocalIndex);
        assert_plain_48_only(&Plr::new(mk_fad(), LAB_LINKS).plan_with_repair(&fa, segments));
    }

    #[test]
    fn plr_native_carrier_skipped_for_stripped_local_adj_sid() {
        // The kernel re-routes the remaining carrier on our own table, not via the adjacency.
        let n = |v| NodeId::new(v).unwrap();
        let segments = vec![
            RepairSegment::AdjSid(n(1), n(3)),
            RepairSegment::NodeSid(n(5)),
        ];
        let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_repair(&mk_fad(), segments);
        assert_plain_48_only(&plan);
    }

    #[test]
    fn plr_native_carrier_skipped_when_first_segment_routes_via_held_neighbor() {
        // Node 1 reaches 4 through held node 2.
        let n = |v| NodeId::new(v).unwrap();
        for first in [4, 2] {
            let segments = vec![
                RepairSegment::NodeSid(n(first)),
                RepairSegment::NodeSid(n(5)),
            ];
            let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_repair(&mk_fad(), segments);
            assert_plain_48_only(&plan);
        }
    }

    #[test]
    fn plr_ecmp_tie_failed_neighbor_keeps_a_route() {
        // Direct 1-3 ties with 1-2-3, so no (3, 3) repair exists.
        let mut t = Plr::new(mk_fad(), &[(1, 2, 5_000), (2, 3, 5_000), (1, 3, 10_000)]);
        let plan = t.fail(3);
        assert!(plan.plr_first_hop_routes.is_empty());
        let r = route(&plan.dest_routes, "fd7e:7e80:3::", 48).expect("held neighbor keeps a route");
        assert_eq!(r.oif_name.as_deref(), Some("veth-n2"));
        assert_eq!(r.action, RouteActionV6::Unicast);
    }

    fn vrf_fad() -> FlexAlgoDef {
        FlexAlgoDef {
            flex_vrf_table: Some(100),
            ..mk_fad()
        }
    }

    fn seg6(carrier: &str) -> EncapSpecV6 {
        EncapSpecV6::Seg6 {
            reduced: true,
            segs: vec![carrier.parse().unwrap()],
        }
    }

    fn assert_no_encapsulated_48(plan: &FlexDataplanePlan) {
        for r in plan.plr_first_hop_routes.iter().chain(&plan.dest_routes) {
            assert!(
                r.prefix_len != 48 || !matches!(r.encap, EncapSpecV6::Seg6 { .. }),
                "{}/48 carries seg6 encap",
                r.dst
            );
        }
    }

    fn assert_plain_via_n3(r: &DesiredV6Route) {
        assert_eq!(r.action, RouteActionV6::Unicast);
        assert_eq!(r.encap, EncapSpecV6::None);
        assert_eq!(r.oif_name.as_deref(), Some("veth-n3"));
        assert_eq!(r.gateway, Some("fd7e:7e8f::3".parse().unwrap()));
        assert_eq!((r.mtu, r.metric, r.nexthop_id), (None, Some(256), None));
    }

    #[test]
    fn plr_step_b_protected_repair_splits_plain_48_and_native_carrier() {
        let plan = Plr::new(mk_fad(), LAB_LINKS).fail(2);
        // SID-addressed traffic to node 4 follows the repair first hop unencapsulated.
        assert_plain_via_n3(route(&plan.dest_routes, "fd7e:7e80:4::", 48).expect("plain /48"));
        // Native locator traffic gets exactly the route VRF mode still puts on the /48.
        let vrf = Plr::new(vrf_fad(), LAB_LINKS).fail(2);
        let mut want = route(&vrf.dest_routes, "fd7e:7e80:4::", 48)
            .unwrap()
            .clone();
        want.prefix_len = 64;
        assert_eq!(route(&plan.dest_routes, "fd7e:7e80:4::", 64), Some(&want));
        // Carriers go in after every plain route: their outer DA is looked up in this table.
        let first_64 = plan
            .dest_routes
            .iter()
            .position(|r| r.prefix_len == 64)
            .unwrap();
        assert!(plan.dest_routes[first_64..]
            .iter()
            .all(|r| r.prefix_len == 64));
    }

    #[test]
    fn plr_step_b_vrf_mode_keeps_the_carrier_on_the_48() {
        let plan = Plr::new(vrf_fad(), LAB_LINKS).fail(2);
        let want = DesiredV6Route {
            table_id: 1601,
            dst: "fd7e:7e80:4::".parse().unwrap(),
            prefix_len: 48,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("sr0".to_string()),
            gateway: None,
            mtu: Some(1500 - 40 + 64),
            metric: Some(256),
            nexthop_id: None,
            encap: seg6("fd7e:7e80:5:4:d010::"),
        };
        assert_eq!(route(&plan.dest_routes, "fd7e:7e80:4::", 48), Some(&want));
        assert!(plan.dest_routes.iter().all(|r| r.prefix_len != 64));
        // VRF mode keeps the repair even when its steering neighbor is held.
        let segments = vec![RepairSegment::NodeSid(NodeId::new(5).unwrap())];
        let plan = Plr::new(vrf_fad(), LAB_LINKS).plan_with_step_b(&[2, 3], 3, segments);
        let r48 = route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap();
        assert_eq!(r48.encap, seg6("fd7e:7e80:5:4:d010::"));
    }

    #[test]
    fn plr_non_vrf_mode_never_encapsulates_a_48() {
        let n = |v| NodeId::new(v).unwrap();
        for peer in [2, 3] {
            assert_no_encapsulated_48(&Plr::new(mk_fad(), LAB_LINKS).fail(peer));
        }
        // Concurrent holds.
        let mut t = Plr::new(mk_fad(), LAB_LINKS);
        t.fail(2);
        t.rt.on_neighbor_down(&t.cfg, n(3), 3);
        t.down.insert(n(3));
        assert_no_encapsulated_48(&t.plan(3));
    }

    #[test]
    fn plr_step_b_stripped_local_adj_sid_steers_the_48_via_the_adjacency() {
        let n = |v| NodeId::new(v).unwrap();
        let segments = vec![
            RepairSegment::AdjSid(n(1), n(3)),
            RepairSegment::NodeSid(n(5)),
        ];
        let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_step_b(&[2], 2, segments);
        assert_plain_via_n3(route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap());
        let r64 = route(&plan.dest_routes, "fd7e:7e80:4::", 64).unwrap();
        assert_eq!(r64.encap, seg6("fd7e:7e80:5:4:d010::"));
        assert_eq!(r64.oif_name.as_deref(), Some("veth-n3"));
    }

    #[test]
    fn plr_step_b_held_steer_neighbor_leaves_the_48_to_the_converged_fallback() {
        let n = |v| NodeId::new(v).unwrap();
        let segments = vec![RepairSegment::NodeSid(n(5))];
        let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_step_b(&[2, 3], 3, segments);
        // The converged table still points at held node 2, so the /48 is unreachable.
        let r48 = route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap();
        assert_eq!(r48.action, RouteActionV6::Unreachable);
        assert_eq!(r48.encap, EncapSpecV6::None);
        assert!(route(&plan.dest_routes, "fd7e:7e80:4::", 64).is_none());
        // A repair that needs no carrier is a plain route, and is refused the same way.
        let segments = vec![RepairSegment::NodeSid(n(4))];
        let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_step_b(&[2, 3], 3, segments);
        let r48 = route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap();
        assert_eq!(r48.action, RouteActionV6::Unreachable);
    }

    #[test]
    fn plr_step_b_carrier_needs_a_first_segment_clear_of_holds() {
        let n = |v| NodeId::new(v).unwrap();
        // Node 4 is reached through held node 2; node 5 is itself held.
        for (held, segment) in [
            (vec![2], RepairSegment::AdjSid(n(4), n(5))),
            (vec![2, 5], RepairSegment::NodeSid(n(5))),
        ] {
            let plan = Plr::new(mk_fad(), LAB_LINKS).plan_with_step_b(&held, 3, vec![segment]);
            assert_plain_via_n3(route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap());
            assert!(
                route(&plan.dest_routes, "fd7e:7e80:4::", 64).is_none(),
                "{held:?}"
            );
        }
    }

    fn assert_no_route_via_n2_or_n3(plan: &FlexDataplanePlan) {
        for r in plan.plr_first_hop_routes.iter().chain(&plan.dest_routes) {
            let oif = r.oif_name.as_deref();
            assert!(
                oif != Some("veth-n2") && oif != Some("veth-n3"),
                "{}/{} goes via held {oif:?}",
                r.dst,
                r.prefix_len
            );
        }
    }

    fn assert_plain_48_via_adj(plan: &FlexDataplanePlan, dst: &str, oif: &str) {
        let r = plan
            .plr_first_hop_routes
            .iter()
            .chain(&plan.dest_routes)
            .find(|r| r.dst == dst.parse::<Ipv6Addr>().unwrap() && r.prefix_len == 48)
            .unwrap_or_else(|| panic!("no /48 to {dst}"));
        assert_eq!(
            (r.oif_name.as_deref(), &r.encap),
            (Some(oif), &EncapSpecV6::None)
        );
    }

    #[test]
    fn plr_second_hold_keeps_plain_repairs_off_the_held_neighbor() {
        // Node 4's repair around 2 is direct-LFA via 3, and node 2's own repair starts at 3.
        let mut t = Plr::new(
            mk_fad(),
            &[
                (1, 2, 2_000),
                (2, 4, 2_000),
                (1, 3, 2_000),
                (3, 4, 5_000),
                (1, 5, 10_000),
                (5, 4, 10_000),
            ],
        );
        t.add_adj(5);
        let plan = t.fail_2_then_3();
        assert_no_route_via_n2_or_n3(&plan);
        for dst in ["fd7e:7e80:2::", "fd7e:7e80:4::"] {
            assert_plain_48_via_adj(&plan, dst, "veth-n5");
            assert!(route(&plan.dest_routes, dst, 64).is_none(), "{dst}");
        }
    }

    #[test]
    fn plr_second_hold_withdraws_the_carrier_through_the_held_neighbor() {
        let mut links = LAB_LINKS.to_vec();
        links.extend([(1, 6, 100_000), (6, 4, 100_000)]);
        let mut t = Plr::new(mk_fad(), &links);
        t.add_adj(6);
        let one = t.fail(2);
        assert!(route(&one.dest_routes, "fd7e:7e80:4::", 64).is_some());
        let n3 = NodeId::new(3).unwrap();
        t.rt.on_neighbor_down(&t.cfg, n3, 3);
        t.down.insert(n3);
        let plan = t.plan(3);
        assert_no_route_via_n2_or_n3(&plan);
        assert_plain_48_via_adj(&plan, "fd7e:7e80:4::", "veth-n6");
        assert!(route(&plan.dest_routes, "fd7e:7e80:4::", 64).is_none());
    }

    #[test]
    fn plr_later_lower_id_hold_keeps_the_first_pre_failure_table() {
        // LAB_LINKS with nodes 2..5 renumbered 3..6, plus stub neighbor 2 so that the
        // second failure has the lower id.
        let links = [
            (1, 2, 2_000),
            (1, 3, 2_000),
            (1, 4, 2_000),
            (3, 4, 40_000),
            (3, 5, 2_000),
            (4, 6, 15_000),
            (5, 6, 15_000),
        ];
        let n2 = NodeId::new(2).unwrap();
        // Second failure in the same second as the first, and one second later.
        for second_at in [2, 3] {
            let mut t = Plr::new(mk_fad(), &links);
            t.add_adj(4);
            let one = t.fail(3);
            let carrier = route(&one.dest_routes, "fd7e:7e80:5::", 64)
                .expect("carrier")
                .clone();
            t.rt.on_neighbor_down(&t.cfg, n2, second_at);
            t.down.insert(n2);
            let two = t.plan(second_at);
            assert_eq!(route(&two.dest_routes, "fd7e:7e80:5::", 64), Some(&carrier));
            let r48 = route(&two.dest_routes, "fd7e:7e80:5::", 48).expect("plain /48");
            assert_eq!(r48.oif_name.as_deref(), Some("veth-n4"));
            if second_at == 3 {
                // The first hold expires at 5; the survivor plans from its own, newer table.
                let after = t.plan(5);
                assert!(route(&after.dest_routes, "fd7e:7e80:5::", 64).is_none());
            }
        }
    }

    /// Node 5 is reached via `first` and, once that is gone, via `second`, whose own repair
    /// goes through node 4 and 6. Loses `first`, recomputes, then loses `second`.
    fn fail_primary_then_its_successor(
        fad: FlexAlgoDef,
        first: u16,
        second: u16,
    ) -> Arc<FlexDataplanePlan> {
        let links = [
            (1, first, 2_000),
            (first, 5, 2_000),
            (1, second, 3_000),
            (second, 5, 3_000),
            (1, 4, 2_000),
            (4, 6, 15_000),
            (5, 6, 15_000),
        ];
        let mut t = Plr::new(fad, &links);
        t.add_adj(4);
        t.fail(first);
        let second = NodeId::new(second).unwrap();
        t.rt.on_neighbor_down(&t.cfg, second, 3);
        t.down.insert(second);
        t.plan(3)
    }

    #[test]
    fn plr_second_hold_repairs_a_destination_that_moved_to_it() {
        // Both id orders: the result must not depend on node numbering.
        for (first, second) in [(3, 2), (2, 3)] {
            let plan = fail_primary_then_its_successor(mk_fad(), first, second);
            let r48 = route(&plan.dest_routes, "fd7e:7e80:5::", 48).expect("plain /48");
            assert_eq!(
                (r48.oif_name.as_deref(), &r48.encap),
                (Some("veth-n4"), &EncapSpecV6::None)
            );
            let r64 = route(&plan.dest_routes, "fd7e:7e80:5::", 64)
                .unwrap_or_else(|| panic!("no carrier, failing {first} then {second}"));
            assert_eq!(r64.encap, seg6("fd7e:7e80:6:5:d010::"));

            let plan = fail_primary_then_its_successor(vrf_fad(), first, second);
            let r48 = route(&plan.dest_routes, "fd7e:7e80:5::", 48).expect("carrier /48");
            assert_eq!(
                r48.encap,
                seg6("fd7e:7e80:6:5:d010::"),
                "failing {first} then {second}"
            );
            let dead = format!("veth-n{second}");
            assert!(route(&plan.dest_routes, "fd7e:7e80:5::", 64).is_none());
            assert_ne!(r48.oif_name.as_deref(), Some(dead.as_str()));
        }
    }

    #[test]
    fn plr_carrier_first_node_is_judged_in_the_repairing_holds_table() {
        // LAB_LINKS plus stub neighbor 6, the first hop to 5. Node 4's repair around 2 starts at
        // 5, which by then has converged around the earlier loss of 6.
        let links = [LAB_LINKS, &[(1, 6, 2_000), (6, 5, 2_000)]].concat();
        // Both id orders.
        for (first, second) in [(6u16, 2u16), (2, 6)] {
            let id = |v: u16| match v {
                6 => first,
                2 => second,
                v => v,
            };
            let links: Vec<_> = links.iter().map(|&(a, b, d)| (id(a), id(b), d)).collect();
            let mut t = Plr::new(mk_fad(), &links);
            t.add_adj(6);
            t.fail(first);
            let second = NodeId::new(second).unwrap();
            t.rt.on_neighbor_down(&t.cfg, second, 3);
            t.down.insert(second);
            let plan = t.plan(3);
            assert_plain_48_via_adj(&plan, "fd7e:7e80:5::", "veth-n3");
            assert_plain_48_via_adj(&plan, "fd7e:7e80:4::", "veth-n3");
            let r64 = route(&plan.dest_routes, "fd7e:7e80:4::", 64)
                .unwrap_or_else(|| panic!("no carrier, failing {first} first"));
            assert_eq!(r64.encap, seg6("fd7e:7e80:5:4:d010::"));
        }
    }

    #[test]
    fn plr_step_b_plain_48_keeps_the_per_peer_nexthop() {
        let n = |v| NodeId::new(v).unwrap();
        let mut t = Plr::new(mk_fad(), LAB_LINKS);
        let adj = &mut t.cfg.probe.adjacencies[1];
        adj.transport_mode = TransportMode::PerDirection;
        adj.transports.push(veer_common::TransportConfig {
            id: TransportId::new(2).unwrap(),
            name: "v6".to_string(),
            iface: "veth-n3-6".to_string(),
            local_addr: "10.98.213.1".parse().unwrap(),
            remote_addr: "10.98.213.3".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1400,
            local_addr6: Some("fd7e:7e8f:3::1".parse().unwrap()),
            remote_addr6: Some("fd7e:7e8f:3::3".parse().unwrap()),
            underlay: veer_common::UnderlayFamily::Ipv6,
            bias_ms: 0.0,
            capacity_mbps: None,
            wg_public_key: None,
            peer_nat_role: None,
        });
        let plan = t.plan_with_step_b(&[2], 3, vec![RepairSegment::NodeSid(n(5))]);
        let r48 = route(&plan.dest_routes, "fd7e:7e80:4::", 48).unwrap();
        assert_eq!(r48.nexthop_id, Some(peer_nexthop_id(201, n(3))));
        assert_eq!((&r48.oif_name, r48.gateway), (&None, None));
        assert_eq!(r48.encap, EncapSpecV6::None);
    }

    #[test]
    fn stale_flex_v6_routes_withdrawn_while_unreachable_guard_preserved() {
        let fa = mk_fad();
        let cfg = mk_cfg(vec![fa.clone()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let d = fa.digest();
        for peer in [n2, n3] {
            rt.adverts.accept(
                peer,
                128,
                1,
                1,
                FlexAlgoAdvert {
                    origin: peer,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: d,
                },
                0,
            );
        }
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for (a, b) in [(n1, n2), (n2, n1), (n1, n3), (n3, n1)] {
            obs.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts.insert(EdgeKey::new(a, b), 10_000_000);
        }
        for (o, p) in [(n2, n1), (n3, n1)] {
            rt.edge_attrs.accept(
                o,
                p,
                1,
                1,
                EdgeAttrEntry {
                    peer_id: p,
                    attr_gen16: 1,
                    affinity_bits: 0,
                    quantized_delay_us: 5000,
                    srlg_ids: Vec::new(),
                },
                0,
            );
        }
        let lsa_db = LsaDb::new(10);
        let (plans_full, _) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
        );
        assert_eq!(plans_full.len(), 1);
        // Simulate kernel table holding full plan's routes.
        let mut existing = BTreeMap::new();
        for r in std::iter::once(&plans_full[0].unreachable_guard)
            .chain(plans_full[0].local_sids.iter())
            .chain(plans_full[0].dest_routes.iter())
        {
            let k = RouteKeyV6 {
                table_id: r.table_id,
                dst: r.dst,
                prefix_len: r.prefix_len,
            };
            existing.insert(
                k.clone(),
                ObservedV6Route {
                    key: k,
                    proto: r.proto,
                    rtm_type: 1,
                    scope: 0,
                    oif_index: 0,
                    gateway: None,
                    mtu: None,
                    metric: None,
                    nexthop_id: None,
                    encap_type: None,
                    seg6_mode: None,
                    seg6_segs: Vec::new(),
                    seg6_local: None,
                },
            );
        }
        assert!(compute_stale_v6_keys(&plans_full[0], &existing).is_empty());

        // Now n3 departs Flex-Algo (participating = false).
        rt.adverts.accept(
            n3,
            128,
            1,
            2,
            FlexAlgoAdvert {
                origin: n3,
                algo: 128,
                participating: false,
                priority: 128,
                fad_digest: d,
            },
            1,
        );
        let (plans_after, _) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            2,
        );
        let stale = compute_stale_v6_keys(&plans_after[0], &existing);
        assert_eq!(stale.len(), 1);
        assert_eq!(
            stale[0].0.dst,
            "fd7e:7e80:3::".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(stale[0].0.prefix_len, 48);

        // On local FAD mismatch (table = None), withdraw-only plan withdraws all SIDs & dests
        // while keeping the /32 unreachable_guard intact.
        let mut wrong_d = d;
        wrong_d[0] ^= 0xff;
        rt.adverts.accept(
            n2,
            128,
            1,
            2,
            FlexAlgoAdvert {
                origin: n2,
                algo: 128,
                participating: true,
                priority: 255, // wins election over local priority 128
                fad_digest: wrong_d,
            },
            2,
        );
        let (plans_mismatch, _) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            3,
        );
        assert_eq!(plans_mismatch.len(), 1);
        let stale_all = compute_stale_v6_keys(&plans_mismatch[0], &existing);
        assert!(!stale_all.is_empty());
        assert!(!stale_all.iter().any(|(k, _, _)| k.prefix_len == 32));
    }

    #[test]
    fn matches_existing_v6_detects_egress_oif_switch() {
        let dst: std::net::Ipv6Addr = "fd7e:7e80:4::".parse().unwrap();
        let key = RouteKeyV6 {
            table_id: 1601,
            dst,
            prefix_len: 48,
        };
        let mut existing = BTreeMap::new();
        existing.insert(
            key.clone(),
            ObservedV6Route {
                key,
                proto: 201,
                rtm_type: 1,
                scope: 0,
                oif_index: 2,
                gateway: None,
                mtu: None,
                metric: Some(256),
                nexthop_id: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );
        let route_same = DesiredV6Route {
            table_id: 1601,
            dst,
            prefix_len: 48,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("wg-2".to_string()),
            gateway: None,
            mtu: None,
            metric: Some(256),
            nexthop_id: None,
            encap: EncapSpecV6::None,
        };
        let mut route_switched = route_same.clone();
        route_switched.oif_name = Some("wg-3".to_string());
        let resolver = |name: &str| match name {
            "wg-2" => Ok(2u32),
            "wg-3" => Ok(3u32),
            other => Err(format!("unknown {other}")),
        };
        assert!(matches_existing_v6_with_oif(
            &route_same,
            &existing,
            resolver
        ));
        assert!(!matches_existing_v6_with_oif(
            &route_switched,
            &existing,
            resolver
        ));
    }

    #[test]
    fn attr_gen16_tracks_sender_origin_not_receiver_and_chunks_over_16_peers() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let fad = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let mut cfg = mk_cfg(vec![fad.clone()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::new(30);
        let mk_lsa_e = |peer: NodeId, gen16: u16| EdgeLsaEntry {
            peer_id: peer,
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: gen16,
            indep_rtt_us: 20_000,
        };
        // Node 2 (sender of 2->3) stays at attr_gen16 = 1; Node 3 (receiver of 2->3) bumps to attr_gen16 = 2.
        lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: LSA_CAP_FLEX_ALGO,
                entries: vec![mk_lsa_e(n1, 1), mk_lsa_e(n3, 1)],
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
                caps: LSA_CAP_FLEX_ALGO,
                entries: vec![mk_lsa_e(n2, 2)],
            },
            0,
        );
        rt.accept_edge_attr(
            &EdgeAttrPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                seq: 1,
                entries: vec![EdgeAttrEntry {
                    peer_id: n3,
                    attr_gen16: 1,
                    affinity_bits: 0,
                    quantized_delay_us: 10_000,
                    srlg_ids: Vec::new(),
                }],
            },
            0,
        );
        let mut obs = BTreeMap::new();
        obs.insert(EdgeKey::new(n2, n3), mk_obs(0.0));
        let input = rt.build_flex_graph_input(
            &cfg,
            &lsa_db,
            &obs,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &fad,
        );
        assert!(
            input.edges.contains_key(&EdgeKey::new(n2, n3)),
            "receiver n3 attr_gen16 bump must NOT drop sender n2's edge 2->3"
        );

        // When sender n2 bumps its own LSA to attr_gen16=2 while EdgeAttr is still gen=1 -> stale edge rejected.
        lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 2,
                frag_idx: 0,
                frag_cnt: 0,
                caps: LSA_CAP_FLEX_ALGO,
                entries: vec![mk_lsa_e(n1, 2), mk_lsa_e(n3, 2)],
            },
            1,
        );
        let input_stale = rt.build_flex_graph_input(
            &cfg,
            &lsa_db,
            &obs,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &fad,
        );
        assert!(!input_stale.edges.contains_key(&EdgeKey::new(n2, n3)));

        // > 16 measured adjacencies (17 peers) must emit 2 fragmented EdgeAttr packets instead of 0.
        cfg.probe.adjacencies.clear();
        let mut delays = BTreeMap::new();
        for p in 2u16..=18u16 {
            let pid = NodeId::new(p).unwrap();
            cfg.probe.adjacencies.push(AdjConfig {
                peer_id: pid,
                peer_name: format!("n{p}"),
                iface: format!("wg{p}"),
                local_addr: std::net::Ipv4Addr::new(10, 98, p as u8, 1),
                remote_addr: std::net::Ipv4Addr::new(10, 98, p as u8, 2),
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
            });
            delays.insert(pid, 10_000);
        }
        let psk = cfg.probe.psk_bytes().unwrap();
        let key = veer_common::derive_node_key(&psk, n1);
        let pkts = rt.maybe_build_outbound_packets(&cfg, 1, &key, &delays, 1);
        let mut kc = veer_common::NodeKeyCache::new();
        let mut attr_entries_decoded = 0usize;
        let mut attr_pkt_cnt = 0usize;
        for wire in &pkts {
            if let Ok(veer_common::Packet::EdgeAttr(ea)) =
                veer_common::decode_packet_with_cache(wire, &psk, &mut kc)
            {
                attr_pkt_cnt += 1;
                attr_entries_decoded += ea.entries.len();
            }
        }
        assert_eq!(attr_pkt_cnt, 2, "expected 2 EdgeAttr packets for 17 peers");
        assert_eq!(
            attr_entries_decoded, 17,
            "expected all 17 EdgeAttr entries decoded"
        );
    }

    #[test]
    fn flex_plan_tracks_active_transport_end_x_and_peer_nexthop() {
        let fa = mk_fad();
        let mut cfg = mk_cfg(vec![fa.clone()]);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let t2_nh6: std::net::Ipv6Addr = "fd7e:7e8f:2::2".parse().unwrap();
        cfg.probe.adjacencies[0].transport_mode = TransportMode::PerDirection;
        cfg.probe.adjacencies[0]
            .transports
            .push(veer_common::TransportConfig {
                id: TransportId::new(2).unwrap(),
                name: "v6".to_string(),
                iface: "veth-n2-6".to_string(),
                local_addr: "10.98.212.1".parse().unwrap(),
                remote_addr: "10.98.212.2".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1400,
                local_addr6: Some("fd7e:7e8f:2::1".parse().unwrap()),
                remote_addr6: Some(t2_nh6),
                underlay: veer_common::UnderlayFamily::Ipv6,
                bias_ms: 0.0,
                capacity_mbps: None,
                wg_public_key: None,
                peer_nat_role: None,
            });
        let mut rt = FlexAlgoRuntime::new(&cfg);
        rt.adverts.accept(
            n2,
            128,
            1,
            1,
            FlexAlgoAdvert {
                origin: n2,
                algo: 128,
                participating: true,
                priority: 128,
                fad_digest: fa.digest(),
            },
            0,
        );
        rt.edge_attrs.accept(
            n2,
            n1,
            1,
            1,
            EdgeAttrEntry {
                peer_id: n1,
                attr_gen16: 1,
                affinity_bits: 0,
                quantized_delay_us: 5000,
                srlg_ids: Vec::new(),
            },
            0,
        );
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for (a, b) in [(n1, n2), (n2, n1)] {
            obs.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts.insert(EdgeKey::new(a, b), 10_000_000);
        }
        let mut active = BTreeMap::new();
        active.insert(n2, TransportId::new(2).unwrap());
        let lsa_db = LsaDb::new(10);
        let (plans, _) =
            rt.recompute_and_plan(&cfg, &lsa_db, &obs, &rtts, &BTreeSet::new(), &active, 1);
        assert_eq!(plans.len(), 1);
        let p = &plans[0];
        // End.X for n2 must carry transport 2's nh6.
        let end_x_n2 = p.local_sids.iter().find(|r| {
            matches!(r.encap, EncapSpecV6::Seg6Local(Seg6LocalSpec::EndXNextCsid { nh6 }) if nh6 == t2_nh6)
        });
        assert!(end_x_n2.is_some(), "expected End.X with transport 2 nh6");
        // Destination /48 for n2 must reference fa.route_proto per-peer nexthop.
        let dest_n2 = p
            .dest_routes
            .iter()
            .find(|r| r.dst == "fd7e:7e80:2::".parse::<std::net::Ipv6Addr>().unwrap())
            .expect("expected dest route for n2");
        assert_eq!(
            dest_n2.nexthop_id,
            Some(peer_nexthop_id(fa.route_proto, n2))
        );
        assert_eq!(dest_n2.oif_name, None);

        // P1-3: During PLR hold on another neighbor (n3), repair routes through multi-transport n2
        // must use n2's per-peer nexthop / active transport 2 (never dead primary iface).
        let n3 = NodeId::new(3).unwrap();
        let mut cfg3 = cfg.clone();
        cfg3.probe.adjacencies.push(AdjConfig {
            peer_id: n3,
            peer_name: "n3".to_string(),
            iface: "veth-n3".to_string(),
            local_addr: "10.98.13.1".parse().unwrap(),
            remote_addr: "10.98.13.3".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 100.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: Some("fd7e:7e8f:13::1".parse().unwrap()),
            remote_addr6: Some("fd7e:7e8f:13::3".parse().unwrap()),
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Unknown,
            bias_ms: 0.0,
            transports: Vec::new(),
        });
        let mut rt3 = FlexAlgoRuntime::new(&cfg3);
        for origin in [n2, n3] {
            rt3.adverts.accept(
                origin,
                128,
                1,
                1,
                FlexAlgoAdvert {
                    origin,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: fa.digest(),
                },
                0,
            );
        }
        let mut lsa3 = LsaDb::new(10);
        let mk_e = |p: NodeId| EdgeLsaEntry {
            peer_id: p,
            flags: veer_common::LSA_FLAG_MTU_VERIFIED,
            peer_epoch: 1,
            raw_offset_ns: 0,
            baseline_offset_ns: 0,
            p95_offset_ns: 0,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 1,
            indep_rtt_us: 10_000,
        };
        lsa3.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: veer_common::LSA_CAP_FLEX_ALGO,
                entries: vec![mk_e(n1), mk_e(n3)],
            },
            0,
        );
        lsa3.accept(
            EdgeLsaPacket {
                origin: n3,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: veer_common::LSA_CAP_FLEX_ALGO,
                entries: vec![mk_e(n1), mk_e(n2)],
            },
            0,
        );
        for (orig, peer, delay) in [
            (n2, n1, 5000),
            (n2, n3, 5000),
            (n3, n1, 5000),
            (n3, n2, 5000),
        ] {
            rt3.edge_attrs.accept(
                orig,
                peer,
                1,
                1,
                EdgeAttrEntry {
                    peer_id: peer,
                    attr_gen16: 1,
                    affinity_bits: 0,
                    quantized_delay_us: delay,
                    srlg_ids: Vec::new(),
                },
                0,
            );
        }
        let mut obs3 = BTreeMap::new();
        let mut rtts3 = BTreeMap::new();
        for (a, b) in [(n1, n2), (n2, n1), (n1, n3), (n3, n1), (n2, n3), (n3, n2)] {
            obs3.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts3.insert(EdgeKey::new(a, b), 10_000_000);
        }
        // Build steady-state table first, then trigger PLR hold on n3.
        let _ = rt3.recompute_and_plan(&cfg3, &lsa3, &obs3, &rtts3, &BTreeSet::new(), &active, 1);
        rt3.on_neighbor_down(&cfg3, n3, 2);
        let mut down = BTreeSet::new();
        down.insert(n3);
        let (plans_hold, _) =
            rt3.recompute_and_plan(&cfg3, &lsa3, &obs3, &rtts3, &down, &active, 2);
        assert_eq!(plans_hold.len(), 1);
        let step_a = plans_hold[0]
            .plr_first_hop_routes
            .iter()
            .find(|r| r.dst == "fd7e:7e80:3::".parse::<std::net::Ipv6Addr>().unwrap())
            .expect("expected Step A PLR route for n3");
        assert_eq!(
            step_a.oif_name.as_deref(),
            Some("veth-n2-6"),
            "PLR Step A must use active transport 2"
        );
    }

    #[test]
    fn suppressed_quant_change_is_sent_later() {
        let raw = r#"
default_backend = "srv6-usid"
lsa_min_interval_ms = 2000
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0
[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1128
route_proto = 200
"#;
        let cfg = AgentConfig::from_toml_str(raw).unwrap();
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let key = [7u8; 32];
        let n2 = NodeId::new(2).unwrap();

        // t=1s: initial refresh sends FlexAlgo + EdgeAttr (gen=2).
        let mut d1 = BTreeMap::new();
        d1.insert(n2, 10_000);
        let p1 = rt.maybe_build_outbound_packets(&cfg, 1, &key, &d1, 1);
        assert_eq!(p1.len(), 2);
        let gen_after_t1 = rt.local_attr_gen16(&cfg);

        // t=2s (1 s < 2 s min interval): quantizer jumps to 20_000 us -> suppressed, NOT lost!
        let mut d2 = BTreeMap::new();
        d2.insert(n2, 20_000);
        let p2 = rt.maybe_build_outbound_packets(&cfg, 1, &key, &d2, 2);
        assert!(p2.is_empty(), "delta EdgeAttr at t=2s must be suppressed");
        assert_eq!(rt.attr_limiter.suppressed, 1);
        assert_eq!(rt.local_attr_gen16(&cfg), gen_after_t1);

        // t=3s (2 s >= 2 s min interval): same 20_000 us (quantizer returns changed=false),
        // yet pending_quant_change fires and emits the deferred EdgeAttr!
        let p3 = rt.maybe_build_outbound_packets(&cfg, 1, &key, &d2, 3);
        assert_eq!(p3.len(), 1, "deferred EdgeAttr must be sent at t=3s");
        assert!(rt.local_attr_gen16(&cfg) > gen_after_t1);
        assert_eq!(rt.attr_orig_quant, 2);
    }

    #[test]
    fn flex_memoization_hits_on_steady_tick_and_invalidates_on_change_n200_d10() {
        // Synthetic N=200, d=10 ring+chords topology verifying H6-X4 memo hit/invalidation and H6-X5 single-row table.
        let n_nodes: u16 = 200;
        let mut toml = String::from(
            r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[flex_algos]]
algo = 128
metric = "quantized-baseline-delay"
ula_prefix = "fd7e:7e80"
table_id = 1128
route_proto = 200
"#,
        );
        // Node 1 has degree 10 (offsets +-1, +-2, +-5, +-17, +-41 mod 200).
        let offsets: [i32; 10] = [1, -1, 2, -2, 5, -5, 17, -17, 41, -41];
        for (i, &off) in offsets.iter().enumerate() {
            let p = ((off.rem_euclid(n_nodes as i32)) + 1) as u16;
            toml.push_str(&format!(
                "[[probe.adjacencies]]\npeer_id = {p}\npeer_name = \"n{p}\"\niface = \"wg{i}\"\nlocal_addr = \"10.98.{i}.1\"\nremote_addr = \"10.98.{i}.2\"\nconfigured_mtu = 1420\ncapacity_mbps = 1000.0\n"
            ));
        }
        let cfg = AgentConfig::from_toml_str(&toml).unwrap();
        let fa = &cfg.flex_algos[0];
        let digest = fa.digest();
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::with_limits(60, 256, 0);
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        let now_ns = 1_000_000_000i64;

        for u in 1u16..=n_nodes {
            let uid = NodeId::new(u).unwrap();
            let mut lsa_entries = Vec::new();
            let mut attr_entries = Vec::new();
            if u != 1 {
                rt.accept_advert(
                    &FlexAlgoPacket {
                        origin: uid,
                        ttl: 4,
                        boot_epoch: 1,
                        seq: 1,
                        algo: 128,
                        participating: true,
                        priority: 128,
                        fad_digest: digest,
                    },
                    now_ns,
                );
            }
            for &off in &offsets {
                let v = ((((u as i32 - 1) + off).rem_euclid(n_nodes as i32)) + 1) as u16;
                let vid = NodeId::new(v).unwrap();
                let d_ms = 5.0 + ((u.wrapping_mul(31) ^ v.wrapping_mul(17)) % 20) as f64;
                obs.insert(EdgeKey::new(uid, vid), mk_obs(0.0));
                rtts.insert(EdgeKey::new(uid, vid), (d_ms * 2_000_000.0) as i64);
                lsa_entries.push(veer_common::EdgeLsaEntry {
                    peer_id: vid,
                    flags: 0,
                    peer_epoch: 1,
                    raw_offset_ns: (d_ms * 1_000_000.0) as i64,
                    baseline_offset_ns: (d_ms * 1_000_000.0) as i64,
                    p95_offset_ns: (d_ms * 1_000_000.0) as i64,
                    jitter_us: 100,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 10_000,
                    residual_mbps_x10: 9_000,
                    effective_mtu: 1420,
                    attr_gen16: 1,
                    indep_rtt_us: (d_ms * 2000.0) as u32,
                });
                if u == 1 {
                    rt.quantizer.update(vid, (d_ms * 1000.0) as i32);
                } else {
                    attr_entries.push(EdgeAttrEntry {
                        peer_id: vid,
                        attr_gen16: 1,
                        affinity_bits: 0,
                        quantized_delay_us: (d_ms * 1000.0) as i32,
                        srlg_ids: Vec::new(),
                    });
                }
            }
            if u != 1 {
                lsa_db.accept(
                    veer_common::EdgeLsaPacket {
                        origin: uid,
                        ttl: 4,
                        boot_epoch: 1,
                        lsa_seq: 1,
                        caps: LSA_CAP_FLEX_ALGO,
                        frag_idx: 0,
                        frag_cnt: 1,
                        entries: lsa_entries,
                    },
                    now_ns,
                );
                rt.accept_edge_attr(
                    &EdgeAttrPacket {
                        origin: uid,
                        ttl: 4,
                        boot_epoch: 1,
                        seq: 1,
                        entries: attr_entries,
                    },
                    now_ns,
                );
            }
        }

        let t_miss = std::time::Instant::now();
        let (p1, s1) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
        );
        let miss_us = t_miss.elapsed().as_micros();
        assert_eq!(rt.memo_misses, 1);
        assert_eq!(rt.memo_hits, 0);
        assert_eq!(s1[0].participants.len(), 200);
        assert_eq!(
            rt.tables[&128].next_hops.len(),
            1,
            "daemon mode must keep only row `me`"
        );

        // Perturb unquantized RTT slightly: steady quantized-delay tick MUST still hit memo cache!
        rtts.insert(
            EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(3).unwrap()),
            12_345_678,
        );
        let t_hit = std::time::Instant::now();
        let (p2, s2) = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            2,
        );
        let hit_us = t_hit.elapsed().as_micros();
        assert_eq!(rt.memo_hits, 1);
        assert_eq!(p1[0].dest_routes.len(), p2[0].dest_routes.len());
        assert_eq!(
            s1[0].repairs_direct_lfa + s1[0].repairs_protected,
            s2[0].repairs_direct_lfa + s2[0].repairs_protected
        );
        eprintln!("BENCH flex_n200_d10: miss={miss_us}us hit={hit_us}us");

        // Change one EdgeAttr quantized delay -> MUST invalidate cache and recompute!
        rt.accept_edge_attr(
            &EdgeAttrPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 1,
                seq: 2,
                entries: vec![EdgeAttrEntry {
                    peer_id: NodeId::new(3).unwrap(),
                    attr_gen16: 1,
                    affinity_bits: 0,
                    quantized_delay_us: 99_000,
                    srlg_ids: Vec::new(),
                }],
            },
            now_ns + 1_000_000_000,
        );
        let t_chg = std::time::Instant::now();
        let _ = rt.recompute_and_plan(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            3,
        );
        let chg_us = t_chg.elapsed().as_micros();
        eprintln!(
            "BENCH flex_n200_d10_change: miss_cold={miss_us}us miss_warm={chg_us}us hit={hit_us}us"
        );
        assert_eq!(
            rt.memo_misses, 2,
            "EdgeAttr change must invalidate Flex memo cache"
        );
    }

    /// A4 gate: mixed-epoch Flex fleets (missing `CAP16_FAD_SEMANTICS_2` on any participant)
    /// MUST use the `v2` APSP path; homogeneous `v3` fleets use SPT-DAG with identical plans.
    #[test]
    fn mixed_epoch_flex_uses_apsp() {
        let cfg = mk_cfg(vec![FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        }]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::new(10);
        let now_ns = 10_000_000_000i64;
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let digest = cfg.flex_algos[0].digest();
        for &orig in &[n2, n3] {
            lsa_db.accept(
                EdgeLsaPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    lsa_seq: 1,
                    frag_idx: 0,
                    frag_cnt: 1,
                    caps: LSA_CAP_FLEX_ALGO,
                    entries: vec![EdgeLsaEntry {
                        peer_id: if orig == n2 { n1 } else { n2 },
                        flags: 2,
                        peer_epoch: 1,
                        raw_offset_ns: 10_000_000,
                        baseline_offset_ns: 10_000_000,
                        p95_offset_ns: 10_000_000,
                        jitter_us: 100,
                        loss_long_ppm: 0,
                        loss_short_ppm: 0,
                        capacity_mbps_x10: 1000,
                        residual_mbps_x10: 1000,
                        effective_mtu: 1420,
                        attr_gen16: 1,
                        indep_rtt_us: 20_000,
                    }],
                },
                now_ns,
            );
            rt.accept_advert(
                &FlexAlgoPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    seq: 1,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: digest,
                },
                now_ns,
            );
        }
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for &(a, b) in &[(n1, n2), (n2, n1), (n2, n3), (n3, n2), (n1, n3), (n3, n1)] {
            obs.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts.insert(EdgeKey::new(a, b), 20_000_000);
        }
        for (orig, peers) in [(n2, vec![n1, n3]), (n3, vec![n1, n2])] {
            rt.accept_edge_attr(
                &EdgeAttrPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    seq: 1,
                    entries: peers
                        .into_iter()
                        .map(|p| EdgeAttrEntry {
                            peer_id: p,
                            attr_gen16: 1,
                            affinity_bits: 0,
                            quantized_delay_us: 10_000,
                            srlg_ids: Vec::new(),
                        })
                        .collect(),
                },
                now_ns,
            );
        }
        // Mixed-epoch: use_spt_dag = false -> MUST use APSP (`used_spt_dag == false`).
        let (p_apsp, _) = rt.recompute_and_plan_with_spt_dag(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
            false,
        );
        assert!(!rt.tables[&128].used_spt_dag);
        assert!(!rt.tables[&128].dist.is_empty());

        // Homogeneous v3 (all participants advertise bit 9): use_spt_dag = true -> SPT-DAG with identical routes.
        let (p_spt, _) = rt.recompute_and_plan_with_spt_dag(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            2,
            true,
        );
        assert!(rt.tables[&128].used_spt_dag);
        assert!(rt.tables[&128].dist.is_empty());
        assert_eq!(p_apsp[0].dest_routes, p_spt[0].dest_routes);
    }

    #[test]
    fn local_index_ua_flex_plan_installs_advertised_slots_and_gates_on_cap_semantics_2() {
        let mut fad = mk_fad();
        fad.ua_alloc = Some(UaAlloc::LocalIndex);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n_hi = NodeId::new(0x1002).unwrap(); // collides low 12 bits with n2!
        let mut cfg = mk_cfg(vec![fad.clone()]);
        cfg.probe.adjacencies[0].peer_id = n2;
        cfg.probe.adjacencies[0].remote_addr6 = Some("fd7e:7e01:12::2".parse().unwrap());
        cfg.probe.adjacencies[1].peer_id = n_hi;
        cfg.probe.adjacencies[1].remote_addr6 = Some("fd7e:7e01:13::2".parse().unwrap());
        assert!(
            cfg.validate().is_ok(),
            "local-index Flex-Algo must accept peer_id 0x1002 <= 0xCFFF"
        );

        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::new(30);
        let now_ns = 10_000_000_000i64;
        let digest = fad.digest();
        for orig in [n2, n_hi] {
            lsa_db.accept(
                veer_common::EdgeLsaPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    lsa_seq: 1,
                    frag_idx: 0,
                    frag_cnt: 1,
                    caps: LSA_CAP_FLEX_ALGO,
                    entries: vec![EdgeLsaEntry {
                        peer_id: n1,
                        flags: 2,
                        peer_epoch: 1,
                        raw_offset_ns: 10_000_000,
                        baseline_offset_ns: 10_000_000,
                        p95_offset_ns: 10_000_000,
                        jitter_us: 100,
                        loss_long_ppm: 0,
                        loss_short_ppm: 0,
                        capacity_mbps_x10: 1000,
                        residual_mbps_x10: 1000,
                        effective_mtu: 1420,
                        attr_gen16: 1,
                        indep_rtt_us: 20_000,
                    }],
                },
                now_ns,
            );
            rt.accept_advert(
                &FlexAlgoPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    seq: 1,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: digest,
                },
                now_ns,
            );
            rt.accept_edge_attr(
                &EdgeAttrPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: 1,
                    seq: 1,
                    entries: vec![EdgeAttrEntry {
                        peer_id: n1,
                        attr_gen16: 1,
                        affinity_bits: 0,
                        quantized_delay_us: 10_000,
                        srlg_ids: Vec::new(),
                    }],
                },
                now_ns,
            );
        }
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for &(a, b) in &[(n1, n2), (n2, n1), (n1, n_hi), (n_hi, n1)] {
            obs.insert(EdgeKey::new(a, b), mk_obs(0.0));
            rtts.insert(EdgeKey::new(a, b), 20_000_000);
        }

        let mut alloc = veer_common::UaAllocator::default();
        alloc.sync_peers(&[n2, n_hi], 10);
        assert_eq!(alloc.slot_for(n2), Some(0xE002));
        assert_eq!(alloc.slot_for(n_hi), Some(0xE000)); // non-colliding first-fit!
        let ua_tbl = UaTable::from_structure_db(
            &veer_common::StructureDb::new(300, 16),
            n1,
            alloc.active_map(),
        );

        // Without CAP16_FAD_SEMANTICS_2 (`use_spt_dag = false`) -> fails closed!
        let (p_blocked, s_blocked) = rt.recompute_and_plan_with_v3(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            10,
            false,
            Some(&ua_tbl),
        );
        assert!(!s_blocked[0].participating);
        assert!(p_blocked[0].local_sids.is_empty());

        // With CAP16_FAD_SEMANTICS_2 (`use_spt_dag = true`) + UaTable -> installs distinct 0xE002 & 0xE000 End.X!
        let (p_ok, s_ok) = rt.recompute_and_plan_with_v3(
            &cfg,
            &lsa_db,
            &obs,
            &rtts,
            &BTreeSet::new(),
            &BTreeMap::new(),
            11,
            true,
            Some(&ua_tbl),
        );
        assert!(s_ok[0].participating);
        let sid_addrs: Vec<std::net::Ipv6Addr> = p_ok[0].local_sids.iter().map(|r| r.dst).collect();
        assert!(
            sid_addrs.contains(&"fd7e:7e80:e002::".parse().unwrap()),
            "missing uA 0xE002 for n2: {sid_addrs:?}"
        );
        assert!(
            sid_addrs.contains(&"fd7e:7e80:e000::".parse().unwrap()),
            "missing non-aliased local-index uA 0xE000 for 0x1002: {sid_addrs:?}"
        );
    }

    fn mk_protected(segments: Vec<RepairSegment>) -> TiLfaRepair {
        let n = |v| NodeId::new(v).unwrap();
        TiLfaRepair {
            plr: n(1),
            dst: n(5),
            failure: veer_cspf::FailureTarget::Node {
                failed: n(6),
                plr: n(1),
            },
            protection_mode: "node",
            first_hop: Some(n(2)),
            segments,
            post_conv_path: Vec::new(),
            post_conv_cost: 1.0,
            slots_used: 3,
            extra_overhead_bytes: 40,
            status: RepairStatus::Protected,
        }
    }

    #[test]
    fn protected_repair_with_missing_local_index_ua_is_not_encodable() {
        let n = |v| NodeId::new(v).unwrap();
        let rep = mk_protected(vec![
            RepairSegment::NodeSid(n(3)),
            RepairSegment::AdjSid(n(3), n(4)),
        ]);
        let mut fa = mk_fad();
        let encode = |fa: &FlexAlgoDef, tbl: Option<&UaTable>| {
            encode_protected_repair(fa, 0xD001, n(1), n(2), n(5), &rep, tbl)
        };
        assert!(matches!(encode(&fa, None), Ok((nh, Some(_))) if nh == n(2)));
        fa.ua_alloc = Some(UaAlloc::LocalIndex);
        assert!(encode(&fa, None).is_err());
        assert!(encode(&fa, Some(&UaTable::default())).is_err());
        let tbl = UaTable::from_entries(BTreeMap::from([((n(3), n(4)), 0xE000)]));
        assert!(matches!(encode(&fa, Some(&tbl)), Ok((_, Some(_)))));
    }

    #[test]
    fn protected_repair_stripped_to_plain_route_needs_no_ua() {
        let n = |v| NodeId::new(v).unwrap();
        let mut fa = mk_fad();
        fa.ua_alloc = Some(UaAlloc::LocalIndex);
        for (segments, steer) in [
            (vec![RepairSegment::AdjSid(n(1), n(3))], n(3)),
            (vec![RepairSegment::NodeSid(n(5))], n(2)),
        ] {
            let rep = mk_protected(segments);
            let got = encode_protected_repair(&fa, 0xD001, n(1), n(2), n(5), &rep, None);
            assert_eq!(got, Ok((steer, None)));
        }
    }

    #[test]
    fn repair_counts_separate_unencodable_from_protected() {
        let n = |v| NodeId::new(v).unwrap();
        let mut fa = mk_fad();
        fa.ua_alloc = Some(UaAlloc::LocalIndex);
        let tbl = UaTable::from_entries(BTreeMap::from([((n(3), n(4)), 0xE000)]));
        let mut counts = RepairCounts::default();
        for adj in [(3, 4), (4, 3)] {
            let rep = mk_protected(vec![
                RepairSegment::NodeSid(n(adj.0)),
                RepairSegment::AdjSid(n(adj.0), n(adj.1)),
            ]);
            counts.add(&fa, 0xD001, n(1), n(5), &rep, Some(&tbl));
        }
        assert_eq!((counts.protected, counts.unencodable), (1, 1));
    }

    fn nid(v: u16) -> NodeId {
        NodeId::new(v).unwrap()
    }

    /// One node of a two-node mesh: `me` with a single adjacency to `peer`.
    fn mk_pair_cfg(me: u16, peer: u16) -> AgentConfig {
        let mut cfg = mk_cfg(vec![mk_fad()]);
        cfg.probe.node_id = nid(me);
        cfg.probe.adjacencies.truncate(1);
        cfg.probe.adjacencies[0].peer_id = nid(peer);
        cfg
    }

    fn originate(
        rt: &mut FlexAlgoRuntime,
        cfg: &AgentConfig,
        epoch: u64,
        delays: &[(u16, i32)],
        mono_s: u64,
    ) -> (Vec<FlexAlgoPacket>, Vec<EdgeAttrPacket>) {
        let psk = cfg.probe.psk_bytes().unwrap();
        let key = veer_common::derive_node_key(&psk, cfg.probe.node_id);
        let delays = delays.iter().map(|&(p, us)| (nid(p), us)).collect();
        let mut kc = veer_common::NodeKeyCache::new();
        let (mut adverts, mut attrs) = (Vec::new(), Vec::new());
        for wire in rt.maybe_build_outbound_packets(cfg, epoch, &key, &delays, mono_s) {
            match veer_common::decode_packet_with_cache(&wire, &psk, &mut kc) {
                Ok(veer_common::Packet::FlexAlgo(p)) => adverts.push(p),
                Ok(veer_common::Packet::EdgeAttr(p)) => attrs.push(p),
                other => panic!("unexpected frame {other:?}"),
            }
        }
        (adverts, attrs)
    }

    fn peer_advert(origin: u16, boot_epoch: u64, seq: u64) -> FlexAlgoPacket {
        FlexAlgoPacket {
            origin: nid(origin),
            ttl: 4,
            boot_epoch,
            seq,
            algo: 128,
            participating: true,
            priority: 128,
            fad_digest: mk_fad().digest(),
        }
    }

    #[test]
    fn peer_restart_reoriginates_rate_limited_with_one_follow_up() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        // (adverts, EdgeAttr frames) emitted on the tick at `t`, and whether it fired.
        let tick = |rt: &mut FlexAlgoRuntime, t: u64| {
            let fired = rt.begin_tick_reorigination(t);
            let (a, e) = originate(rt, &cfg, 1, &[(2, 10_000), (3, 10_000)], t);
            (fired, a.len(), e.len())
        };
        assert_eq!(tick(&mut rt, 100), (false, 1, 1), "initial origination");
        assert_eq!(tick(&mut rt, 101), (false, 0, 0));

        // A new origin.
        rt.accept_advert(&peer_advert(2, 1, 1), 0);
        assert_eq!(tick(&mut rt, 102), (true, 1, 1));
        // A newer seq in the same boot epoch is an ordinary refresh.
        rt.accept_advert(&peer_advert(2, 1, 2), 0);
        assert_eq!(tick(&mut rt, 103), (false, 0, 0));
        assert_eq!(tick(&mut rt, 104), (false, 0, 0));
        assert_eq!(tick(&mut rt, 105), (false, 1, 1), "one follow-up at +3 s");

        // A second restart within 5 s of the last re-origination is deferred, not lost.
        rt.accept_advert(&peer_advert(2, 2, 1), 0);
        assert_eq!(tick(&mut rt, 106), (false, 0, 0));
        assert_eq!(tick(&mut rt, 107), (true, 1, 1));
        assert_eq!(tick(&mut rt, 108), (false, 0, 0));
        assert_eq!(tick(&mut rt, 109), (false, 0, 0));
        assert_eq!(tick(&mut rt, 110), (false, 1, 1));
        assert_eq!(tick(&mut rt, 111), (false, 0, 0));
    }

    #[test]
    fn probe_reset_and_advert_of_one_restart_reoriginate_once() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        rt.request_reorigination(nid(2), 5);
        assert!(rt.begin_tick_reorigination(10));
        rt.accept_advert(&peer_advert(2, 5, 1), 0);
        rt.request_reorigination(nid(2), 4);
        assert!(!rt.begin_tick_reorigination(100));
        // Revocation or key rotation forgets the watermark: a compromised key may have maxed it.
        rt.request_reorigination(nid(3), u64::MAX);
        assert!(rt.begin_tick_reorigination(200));
        rt.purge_origin(nid(3));
        rt.request_reorigination(nid(3), 7);
        assert!(rt.begin_tick_reorigination(300));
    }

    #[test]
    fn reorigination_stays_bounded_under_boot_epoch_churn() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut fired = Vec::new();
        // Five peers present a new boot epoch on every tick for ten minutes.
        for t in 0..600u64 {
            for peer in 2..=6 {
                rt.request_reorigination(nid(peer), t + 1);
            }
            if rt.begin_tick_reorigination(t) {
                fired.push(t);
            }
        }
        assert_eq!(
            &fired[..2],
            &[0, 5],
            "simultaneous restarts coalesce into one send"
        );
        assert!(
            fired
                .windows(2)
                .skip(3)
                .all(|w| w[1] - w[0] >= EDGE_ATTR_REFRESH_S),
            "sustained churn must back off to the refresh period: {fired:?}"
        );
        assert!(fired.len() >= 20, "requests must not be dropped: {fired:?}");
    }

    #[test]
    fn reorigination_stays_bounded_at_any_request_period() {
        let cfg = mk_cfg(vec![mk_fad()]);
        // A crash loop (~10 s), and periods around the refresh and the backoff reset.
        for period in [1u64, 10, 12, 31, 61, 89, 91, 120] {
            let mut rt = FlexAlgoRuntime::new(&cfg);
            let mut fired = 0u64;
            for t in 0..3600u64 {
                if t % period == 0 {
                    rt.request_reorigination(nid(2), t + 1);
                }
                fired += u64::from(rt.begin_tick_reorigination(t));
            }
            // One per refresh period once a burst of four is spent.
            assert!(
                fired <= 4 + 3600 / EDGE_ATTR_REFRESH_S,
                "period {period}: {fired} early sends"
            );
        }
    }

    #[test]
    fn restart_grace_never_keeps_a_route_over_an_adjacency_the_fad_excludes() {
        let mut cfg = mk_cfg(vec![mk_fad()]);
        cfg.flex_algos[0].exclude_any_affinity = 0x2;
        cfg.probe.adjacencies[0].affinity_bits = 0x2;
        let existing = dump(&[
            mk_installed("fd7e:7e80:2::", 48, 2, "fd7e:7e8f::2"),
            mk_installed("fd7e:7e80:3::", 48, 3, "fd7e:7e8f::3"),
        ]);
        assert_eq!(
            survivors(&existing, Some(&hops_of(&cfg))),
            kept(&["fd7e:7e80:3::"])
        );
    }

    #[test]
    fn restart_grace_applies_srlg_and_mtu_constraints_and_registry_membership() {
        let base = mk_cfg(vec![mk_fad()]);
        let existing = dump(&[
            mk_installed("fd7e:7e80:2::", 48, 2, "fd7e:7e8f::2"),
            mk_installed("fd7e:7e80:3::", 48, 3, "fd7e:7e8f::3"),
        ]);
        let only_n3 = kept(&["fd7e:7e80:3::"]);

        let mut cfg = base.clone();
        cfg.flex_algos[0].exclude_srlg = vec![7];
        cfg.probe.adjacencies[0].srlg_ids = vec![7];
        assert_eq!(survivors(&existing, Some(&hops_of(&cfg))), only_n3);

        let mut cfg = base.clone();
        cfg.flex_algos[0].min_link_mtu = Some(1500);
        cfg.probe.adjacencies[0].configured_mtu = 1420;
        assert_eq!(survivors(&existing, Some(&hops_of(&cfg))), only_n3);

        // Destination 2 was revoked or removed while we were down, though its next hop is up.
        let revoked = hops_with(&base, &[], Some(&[1, 3]));
        assert_eq!(survivors(&existing, Some(&revoked)), only_n3);
    }

    #[test]
    fn restart_grace_ends_for_an_algo_whose_election_this_node_lost() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let lsa_db = LsaDb::new(30);
        let none = BTreeSet::new();
        let no_tx = BTreeSet::new();
        let incoming = BTreeMap::new();
        let known = RetainInputs {
            lsa_db: &lsa_db,
            down_peers: &none,
            down_tx: &no_tx,
            incoming: &incoming,
            listening: true,
            members: None,
        };
        // (advertised priority, same FAD digest, still retains)
        for case @ (priority, same_fad, retains) in [
            (200, false, false),
            (200, true, true),
            (100, false, true),
            (128, false, false),
        ] {
            let mut rt = FlexAlgoRuntime::new(&cfg);
            assert!(rt
                .restart_retain_hops(&cfg, &known, veth_ifindex)
                .contains_key(&128));
            let mut advert = peer_advert(7, 1, 1);
            advert.priority = priority;
            if !same_fad {
                advert.fad_digest = [0xEE; 16];
            }
            rt.accept_advert(&advert, 0);
            let hops = rt.restart_retain_hops(&cfg, &known, veth_ifindex);
            assert_eq!(hops.contains_key(&128), retains, "{case:?}");
        }
    }

    #[test]
    fn unmeasured_adjacency_keeps_last_advertised_delay() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let entries = |pkts: Vec<EdgeAttrPacket>| -> Vec<(u16, i32, u16)> {
            pkts.iter()
                .flat_map(|p| &p.entries)
                .map(|e| (e.peer_id.get(), e.quantized_delay_us, e.attr_gen16))
                .collect()
        };
        let (_, first) = originate(&mut rt, &cfg, 1, &[(2, 10_000)], 1);
        assert_eq!(
            entries(first),
            vec![(2, 10_000, 2)],
            "never measured n3 is omitted"
        );
        let (_, refresh) = originate(&mut rt, &cfg, 1, &[], 40);
        assert_eq!(entries(refresh), vec![(2, 10_000, 2)]);
        assert_eq!((rt.attr_orig_refresh, rt.attr_orig_quant), (1, 1));
    }

    #[test]
    fn restarted_node_gets_flex_route_without_waiting_for_peer_refresh() {
        let (cfg1, cfg7) = (mk_pair_cfg(1, 7), mk_pair_cfg(7, 1));
        let (n1, n7) = (nid(1), nid(7));
        let mut node7 = FlexAlgoRuntime::new(&cfg7);

        // Node 7 has run for a while against the first PE1.
        let mut pe1_old = FlexAlgoRuntime::new(&cfg1);
        for a in originate(&mut pe1_old, &cfg1, 1, &[], 100).0 {
            node7.accept_advert(&a, 0);
        }
        for t in 100..=110 {
            node7.begin_tick_reorigination(t);
            originate(&mut node7, &cfg7, 1, &[(1, 5_000)], t);
        }

        // PE1 restarts and sends its first advert.
        let mut pe1 = FlexAlgoRuntime::new(&cfg1);
        for a in originate(&mut pe1, &cfg1, 2, &[], 120).0 {
            node7.accept_advert(&a, 0);
        }
        node7.begin_tick_reorigination(121);
        // Node 7's gauge to PE1 was reset by the restart, so it has no current measurement.
        let (adverts, attrs) = originate(&mut node7, &cfg7, 1, &[], 121);

        let mut lsa_db = LsaDb::new(30);
        lsa_db.accept(
            EdgeLsaPacket {
                origin: n7,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: LSA_CAP_FLEX_ALGO,
                entries: vec![EdgeLsaEntry {
                    peer_id: n1,
                    flags: 0,
                    peer_epoch: 2,
                    raw_offset_ns: 0,
                    baseline_offset_ns: 0,
                    p95_offset_ns: 0,
                    jitter_us: 100,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 1000,
                    residual_mbps_x10: 1000,
                    effective_mtu: 1420,
                    attr_gen16: node7.local_attr_gen16(&cfg7),
                    indep_rtt_us: 10_000,
                }],
            },
            0,
        );
        let obs: BTreeMap<EdgeKey, DirectedObservation> = [(n1, n7), (n7, n1)]
            .map(|(a, b)| (EdgeKey::new(a, b), mk_obs(0.0)))
            .into();
        let route = |pe1: &mut FlexAlgoRuntime| {
            pe1.recompute_and_plan(
                &cfg1,
                &lsa_db,
                &obs,
                &BTreeMap::new(),
                &BTreeSet::new(),
                &BTreeMap::new(),
                122,
            );
            pe1.has_route_to(128, n1, n7)
        };

        for a in &adverts {
            pe1.accept_advert(a, 0);
        }
        assert!(!route(&mut pe1), "node 7's EdgeAttr is still missing");
        for e in &attrs {
            pe1.accept_edge_attr(e, 0);
        }
        assert!(
            route(&mut pe1),
            "node 7 must re-originate without waiting for its refresh"
        );
    }

    /// An LSA from `origin` in `boot_epoch`, naming `attr_gen16` as its current EdgeAttr generation.
    fn mk_gen_lsa(origin: u16, peer: u16, boot_epoch: u64, attr_gen16: u16) -> EdgeLsaPacket {
        EdgeLsaPacket {
            origin: nid(origin),
            ttl: 4,
            boot_epoch,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_FLEX_ALGO,
            entries: vec![EdgeLsaEntry {
                peer_id: nid(peer),
                flags: 0,
                peer_epoch: 1,
                raw_offset_ns: 0,
                baseline_offset_ns: 0,
                p95_offset_ns: 0,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 1000,
                effective_mtu: 1420,
                attr_gen16,
                indep_rtt_us: 10_000,
            }],
        }
    }

    fn mk_gen_attr(origin: u16, peer: u16, boot_epoch: u64, attr_gen16: u16) -> EdgeAttrPacket {
        EdgeAttrPacket {
            origin: nid(origin),
            ttl: 4,
            boot_epoch,
            seq: 1,
            entries: vec![EdgeAttrEntry {
                peer_id: nid(peer),
                attr_gen16,
                affinity_bits: 0,
                quantized_delay_us: 10_000,
                srlg_ids: Vec::new(),
            }],
        }
    }

    #[test]
    fn edge_attr_generation_ahead_of_its_lsa_is_accepted_only_within_one_boot_epoch() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let obs: BTreeMap<EdgeKey, DirectedObservation> =
            [(EdgeKey::new(nid(2), nid(3)), mk_obs(0.0))].into();
        // (LSA epoch, LSA generation, EdgeAttr epoch, EdgeAttr generation, edge usable)
        let cases = [
            (2, 3, 2, 3, true),
            (2, 3, 2, 4, true),
            (2, 3, 2, 2, false),
            // The generation wraps from 65535 to 1.
            (2, 65535, 2, 1, true),
            (2, 1, 2, 65535, false),
            (2, 3, 1, 4, false),
            (1, 3, 2, 4, false),
            (2, 3, 1, 2, false),
        ];
        for case @ (lsa_epoch, lsa_gen, attr_epoch, attr_gen, usable) in cases {
            let mut rt = FlexAlgoRuntime::new(&cfg);
            let mut lsa_db = LsaDb::new(30);
            lsa_db.accept(mk_gen_lsa(2, 3, lsa_epoch, lsa_gen), 0);
            rt.accept_edge_attr(&mk_gen_attr(2, 3, attr_epoch, attr_gen), 0);
            let input = rt.build_flex_graph_input(
                &cfg,
                &lsa_db,
                &obs,
                &BTreeMap::new(),
                &BTreeSet::new(),
                &mk_fad(),
            );
            assert_eq!(
                input.edges.contains_key(&EdgeKey::new(nid(2), nid(3))),
                usable,
                "{case:?}"
            );
        }
    }

    #[test]
    fn restarted_peers_lsa_arriving_after_its_edge_attr_is_not_hidden_by_the_memo() {
        let cfg = mk_pair_cfg(1, 7);
        let (n1, n7) = (nid(1), nid(7));
        let obs: BTreeMap<EdgeKey, DirectedObservation> = [(n1, n7), (n7, n1)]
            .map(|(a, b)| (EdgeKey::new(a, b), mk_obs(0.0)))
            .into();
        let mut rt = FlexAlgoRuntime::new(&cfg);
        let mut lsa_db = LsaDb::new(30);
        let mut route = |rt: &mut FlexAlgoRuntime, lsa: EdgeLsaPacket| {
            lsa_db.accept(lsa, 0);
            rt.recompute_and_plan(
                &cfg,
                &lsa_db,
                &obs,
                &BTreeMap::new(),
                &BTreeSet::new(),
                &BTreeMap::new(),
                100,
            );
            rt.has_route_to(128, n1, n7)
        };
        rt.accept_advert(&peer_advert(7, 2, 1), 0);
        rt.accept_edge_attr(&mk_gen_attr(7, 1, 2, 2), 0);

        assert!(
            !route(&mut rt, mk_gen_lsa(7, 1, 1, 1)),
            "the LSA is from the old boot epoch"
        );
        // Same generation and capabilities as before: only the boot epoch moved.
        assert!(route(&mut rt, mk_gen_lsa(7, 1, 2, 1)));
    }

    fn mk_installed(dst: &str, prefix_len: u8, oif_index: u32, gateway: &str) -> ObservedV6Route {
        ObservedV6Route {
            key: RouteKeyV6 {
                table_id: mk_fad().table_id,
                dst: dst.parse().unwrap(),
                prefix_len,
            },
            proto: mk_fad().route_proto,
            rtm_type: 1,
            scope: 0,
            oif_index,
            gateway: Some(gateway.parse().unwrap()),
            mtu: None,
            metric: Some(256),
            nexthop_id: None,
            encap_type: None,
            seg6_mode: None,
            seg6_segs: Vec::new(),
            seg6_local: None,
        }
    }

    fn dump(routes: &[ObservedV6Route]) -> BTreeMap<RouteKeyV6, ObservedV6Route> {
        routes.iter().map(|r| (r.key.clone(), r.clone())).collect()
    }

    fn veth_ifindex(name: &str) -> Option<u32> {
        match name {
            "veth-n2" => Some(2),
            "veth-n3" => Some(3),
            _ => None,
        }
    }

    /// Destinations of `existing` that a tick during the restart grace leaves installed.
    fn survivors(
        existing: &BTreeMap<RouteKeyV6, ObservedV6Route>,
        hops: Option<&FlexRetainHops>,
    ) -> Vec<(String, u8)> {
        let plan = build_withdraw_only_flex_plan(&mk_fad()).unwrap();
        let gone: BTreeSet<RouteKeyV6> = stale_v6_to_withdraw(&plan, existing, hops)
            .into_iter()
            .map(|(k, _, _)| k)
            .collect();
        existing
            .keys()
            .filter(|k| !gone.contains(k))
            .map(|k| (k.dst.to_string(), k.prefix_len))
            .collect()
    }

    fn kept(dsts: &[&str]) -> Vec<(String, u8)> {
        dsts.iter().map(|d| (d.to_string(), 48)).collect()
    }

    /// Retention hops as built by a tick with no LSA yet and both adjacencies heard or listening.
    fn hops_of(cfg: &AgentConfig) -> FlexRetainHops {
        hops_with(cfg, &[], None)
    }

    fn hops_with(
        cfg: &AgentConfig,
        down_tx: &[(NodeId, TransportId)],
        members: Option<&[u16]>,
    ) -> FlexRetainHops {
        let known = RetainInputs {
            lsa_db: &LsaDb::new(30),
            down_peers: &BTreeSet::new(),
            down_tx: &down_tx.iter().copied().collect(),
            incoming: &BTreeMap::new(),
            listening: true,
            members: members.map(|m| m.iter().map(|&n| nid(n)).collect()),
        };
        FlexRetainHops::new(cfg, &cfg.flex_algos[0], &known, veth_ifindex)
    }

    #[test]
    fn restarted_node_keeps_installed_flex_route_while_relearning() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let mut rt = FlexAlgoRuntime::new(&cfg);
        // First tick after a restart: nothing learned yet, so the plan has no remote route.
        let (plans, _) = rt.recompute_and_plan(
            &cfg,
            &LsaDb::new(30),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            1,
        );
        assert!(!rt.has_route_to(128, nid(1), nid(2)));
        let existing = dump(&[mk_installed("fd7e:7e80:2::", 48, 2, "fd7e:7e8f::2")]);
        let key = existing.keys().next().unwrap().clone();
        assert_eq!(
            stale_v6_to_withdraw(&plans[0], &existing, None),
            vec![(key, 0, Some(256))],
            "after the grace the route is stale"
        );
        let hops = hops_of(&cfg);
        assert!(stale_v6_to_withdraw(&plans[0], &existing, Some(&hops)).is_empty());
    }

    #[test]
    fn restart_grace_keeps_only_plain_unicast_48s_through_a_configured_hop() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let plain = |dst: &str| mk_installed(dst, 48, 2, "fd7e:7e8f::2");
        let mut carrier = mk_installed("fd7e:7e80:4::", 64, 2, "fd7e:7e8f::2");
        carrier.encap_type = Some(5);
        let mut encap = plain("fd7e:7e80:5::");
        encap.encap_type = Some(5);
        let mut sid = plain("fd7e:7e80:e002::");
        sid.encap_type = Some(7);
        sid.seg6_local = Some(Seg6LocalSpec::EndNextCsid);
        let mut unreachable = plain("fd7e:7e80:6::");
        unreachable.rtm_type = 7;
        let existing = dump(&[
            plain("fd7e:7e80:2::"),
            mk_installed("fd7e:7e80:3::", 48, 3, "fd7e:7e8f::3"),
            carrier,
            mk_installed("fd7e:7e80:8::", 64, 2, "fd7e:7e8f::2"),
            encap,
            sid,
            unreachable,
            // The adjacency was re-addressed, or its interface is no longer configured.
            mk_installed("fd7e:7e80:9::", 48, 2, "fd7e:7e8f::9"),
            mk_installed("fd7e:7e80:a::", 48, 9, "fd7e:7e8f::2"),
        ]);
        assert_eq!(survivors(&existing, None), Vec::new());
        assert_eq!(
            survivors(&existing, Some(&hops_of(&cfg))),
            kept(&["fd7e:7e80:2::", "fd7e:7e80:3::"])
        );
    }

    #[test]
    fn restart_grace_never_keeps_a_route_via_a_down_neighbor() {
        let cfg = mk_cfg(vec![mk_fad()]);
        let n2 = nid(2);
        let primary = (n2, TransportId::PRIMARY);
        let existing = dump(&[
            mk_installed("fd7e:7e80:2::", 48, 2, "fd7e:7e8f::2"),
            mk_installed("fd7e:7e80:3::", 48, 3, "fd7e:7e8f::3"),
        ]);
        let both = kept(&["fd7e:7e80:2::", "fd7e:7e80:3::"]);
        let only_n3 = kept(&["fd7e:7e80:3::"]);
        let heard = || {
            let mut st = IncomingEdgeStats::new(0.2, 100);
            assert!(st.record_probe(1, 1, 1_000, 2_000, 1, 0, 0, 0));
            st
        };
        let mut silent = heard();
        assert!(silent.check_silent_timeout(1_000_000_000, 1));
        // n2's LSA says it cannot hear us.
        let mut deaf = LsaDb::new(30);
        deaf.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: LSA_CAP_FLEX_ALGO,
                entries: vec![EdgeLsaEntry {
                    peer_id: nid(1),
                    flags: veer_common::LSA_FLAG_LINK_DOWN,
                    peer_epoch: 1,
                    raw_offset_ns: 0,
                    baseline_offset_ns: 0,
                    p95_offset_ns: 0,
                    jitter_us: 0,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 1000,
                    residual_mbps_x10: 1000,
                    effective_mtu: 1420,
                    attr_gen16: 1,
                    indep_rtt_us: 0,
                }],
            },
            0,
        );
        let clean = LsaDb::new(30);
        let none = BTreeSet::new();
        let no_tx = BTreeSet::new();
        let after = |lsa: &LsaDb,
                     down: &BTreeSet<NodeId>,
                     down_tx: &BTreeSet<(NodeId, TransportId)>,
                     n2_stats: Option<&IncomingEdgeStats>,
                     listening: bool| {
            let mut incoming: BTreeMap<_, _> = [((nid(3), TransportId::PRIMARY), heard())].into();
            if let Some(st) = n2_stats {
                incoming.insert(primary, st.clone());
            }
            let known = RetainInputs {
                lsa_db: lsa,
                down_peers: down,
                down_tx,
                incoming: &incoming,
                listening,
                members: None,
            };
            let hops = FlexRetainHops::new(&cfg, &cfg.flex_algos[0], &known, veth_ifindex);
            survivors(&existing, Some(&hops))
        };
        let up = heard();
        // Sending our own probes creates the entry without hearing anything.
        let unheard = IncomingEdgeStats::new(0.2, 100);

        assert_eq!(after(&clean, &none, &no_tx, Some(&up), false), both);
        assert_eq!(
            after(&clean, &[n2].into(), &no_tx, Some(&up), true),
            only_n3
        );
        assert_eq!(
            after(&clean, &none, &[primary].into(), Some(&up), true),
            only_n3
        );
        assert_eq!(after(&clean, &none, &no_tx, Some(&silent), true), only_n3);
        // A neighbor that died while we were down: tolerated only for the first probe timeout.
        assert_eq!(after(&clean, &none, &no_tx, None, true), both);
        assert_eq!(after(&clean, &none, &no_tx, None, false), only_n3);
        assert_eq!(after(&clean, &none, &no_tx, Some(&unheard), false), only_n3);
        // Its LSA may still describe our downtime during that window, not after it.
        assert_eq!(after(&deaf, &none, &no_tx, Some(&up), true), both);
        assert_eq!(after(&deaf, &none, &no_tx, Some(&up), false), only_n3);
    }

    #[test]
    fn restart_grace_follows_a_multi_transport_nexthop() {
        let mut cfg = mk_cfg(vec![mk_fad()]);
        cfg.probe.adjacencies[0].transport_mode = TransportMode::Failover;
        cfg.probe.adjacencies[0].transports = vec![serde_json::from_str(
            r#"{"id":2,"name":"backup","iface":"veth-n2b","local_addr":"10.98.22.1",
                "remote_addr":"10.98.22.2","configured_mtu":1420}"#,
        )
        .unwrap()];
        let mut via_nh = mk_installed("fd7e:7e80:2::", 48, 2, "fd7e:7e8f::2");
        via_nh.nexthop_id = Some(peer_nexthop_id(mk_fad().route_proto, nid(2)));
        let mut removed_peer = mk_installed("fd7e:7e80:9::", 48, 2, "fd7e:7e8f::2");
        removed_peer.nexthop_id = Some(peer_nexthop_id(mk_fad().route_proto, nid(9)));
        let existing = dump(&[via_nh, removed_peer]);
        assert_eq!(
            survivors(&existing, Some(&hops_of(&cfg))),
            kept(&["fd7e:7e80:2::"])
        );

        let down_tx = [
            TransportId::PRIMARY,
            cfg.probe.adjacencies[0].transports[0].id,
        ]
        .map(|t| (nid(2), t));
        let one = hops_with(&cfg, &down_tx[..1], None);
        assert_eq!(survivors(&existing, Some(&one)), kept(&["fd7e:7e80:2::"]));
        let both = hops_with(&cfg, &down_tx, None);
        assert_eq!(survivors(&existing, Some(&both)), Vec::new());
    }
}
