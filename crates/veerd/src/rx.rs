// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::api::{
    ControlFrameKind, ControlPlaneCounters, ControlRxResult, ControlTxPath, RelayCounters,
};
use crate::compute::PolicyRuntime;
use crate::dataplane_sync::apply_failovers_batch_2pc;
use crate::flex_runtime::FlexAlgoRuntime;
use crate::identity_rt::{decrement_frame_ttl_in_place, IdentityRuntime, RxDecodeOutcome};
use crate::netns_io::{now_unix_ms, send_control_to_peer};
use crate::relay::{
    is_edge_lsa_urgent, is_edge_transport_urgent, select_relay_peers_memo, RelayClass, RelayPolicy,
    RelayView,
};
use crate::shipper::EventShipperHandle;
use crate::transport_runtime::{
    peer_supports_multi_transport, EdgeTransportDb, TransportMeasurementTracker,
};
use crate::wg_nat::WgNatRuntime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddrV4;
use std::sync::Arc;
use veer_common::{
    decrement_edge_attr_ttl_in_place, decrement_edge_transport_ttl_in_place,
    decrement_endpoint_observe_ttl_in_place, decrement_lsa_ttl_in_place,
    decrement_punch_coord_ttl_in_place, encode_mtu_probe, ActiveWireEpoch, AdjConfig, AgentConfig, EdgeKey,
    MtuProbePacket, NodeId, NodeKeyCache, ObjectiveKind, Packet, TeEvent, TransportId,
    LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN,
};
use veer_cspf::{
    solve_color10_cached_mtu_pen, solve_color20_cached_mtu, solve_color30_cached_mtu_pen,
    SingleSourceCache, TopologyGraph,
};
use veer_dataplane::{BackendContext, NetnsRouteProgrammer};
use veer_probe::clock::epoch_above_echo;
use veer_probe::lsa::LsaDb;
use veer_probe::metrics::Counters;
use veer_probe::mtu::MtuState;
use veer_probe::stats::IncomingEdgeStats;
use tokio::net::UdpSocket;

pub(crate) struct RxFrameCtx<'a> {
    pub(crate) cfg: &'a AgentConfig,
    pub(crate) psk: &'a [u8; 32],
    pub(crate) boot_epoch: &'a mut u64,
    pub(crate) base_lsa_caps: u8,
    pub(crate) key_cache: &'a mut NodeKeyCache,
    pub(crate) identity_rt: &'a mut IdentityRuntime,
    pub(crate) counters: &'a mut Counters,
    pub(crate) ctrl_counters: &'a mut ControlPlaneCounters,
    pub(crate) relay_policy: RelayPolicy,
    pub(crate) relay_view: &'a mut RelayView,
    pub(crate) relay_counters: &'a mut RelayCounters,
    pub(crate) last_sent_entries: &'a [veer_common::EdgeLsaEntry],
    pub(crate) incoming: &'a mut BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    pub(crate) silent_down_peers: &'a mut BTreeSet<NodeId>,
    pub(crate) silent_since_ns: &'a mut BTreeMap<NodeId, i64>,
    pub(crate) plr_notified_silent: &'a mut BTreeSet<NodeId>,
    pub(crate) long_silent_thr_ns: i64,
    pub(crate) prev_down_peers: &'a BTreeSet<NodeId>,
    pub(crate) down_tx_ifaces: &'a BTreeSet<(NodeId, TransportId)>,
    pub(crate) active_outbound: &'a BTreeMap<NodeId, TransportId>,
    pub(crate) mtu_states: &'a mut BTreeMap<(NodeId, TransportId), MtuState>,
    pub(crate) tx_tracker: &'a mut TransportMeasurementTracker,
    pub(crate) edge_tx_db: &'a mut EdgeTransportDb,
    pub(crate) adj_map: &'a BTreeMap<NodeId, AdjConfig>,
    pub(crate) adj_sockets: &'a BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    pub(crate) lsa_db: &'a mut LsaDb,
    pub(crate) flex_rt: &'a mut FlexAlgoRuntime,
    pub(crate) wg_nat: &'a mut WgNatRuntime,
    pub(crate) wg_client: Option<&'a mut veer_dataplane::WgNetlinkClient>,
    pub(crate) wg_nudge_peers: &'a mut Vec<NodeId>,
    pub(crate) topology_gen: &'a mut u64,
    pub(crate) last_graph: &'a mut TopologyGraph,
    pub(crate) policies: &'a mut [PolicyRuntime],
    pub(crate) programmer: &'a mut NetnsRouteProgrammer,
    pub(crate) backend_ctx: &'a BackendContext,
    pub(crate) events: &'a mut VecDeque<TeEvent>,
    pub(crate) shipper: &'a EventShipperHandle,
    pub(crate) verify_errors: &'a mut u64,
    pub(crate) apply_errors: &'a mut u64,
    pub(crate) events_gen: &'a mut u64,
    pub(crate) pending_reset_nodes: &'a mut Vec<NodeId>,
    pub(crate) fast_attack_triggered: &'a mut bool,
    pub(crate) urgent_delay_lsa_rx: &'a mut bool,
    pub(crate) allow_writes: bool,
}

/// Shared relay dispatcher across all 6 flooded control-plane frame types (v0.5.0 PR 3).
#[allow(clippy::too_many_arguments)]
async fn relay_frame_to_peers(
    ctx: &mut RxFrameCtx<'_>,
    kind: ControlFrameKind,
    origin: NodeId,
    from_peer: NodeId,
    origin_epoch: u64,
    class: RelayClass,
    fwd: &[u8],
    require_multi_tx_cap: bool,
) {
    let (decisions, memo_hit) = select_relay_peers_memo(
        ctx.relay_policy,
        ctx.relay_view,
        ctx.cfg.probe.node_id,
        origin,
        from_peer,
        origin_epoch,
        class,
        &ctx.cfg.probe.adjacencies,
    );
    if let Some(hit) = memo_hit {
        ctx.relay_counters.record_memo(hit);
    }
    for &(idx, decision) in decisions.iter() {
        let adj = &ctx.cfg.probe.adjacencies[usize::from(idx)];
        if require_multi_tx_cap && !peer_supports_multi_transport(ctx.lsa_db, adj.peer_id) {
            continue;
        }
        ctx.relay_counters.record(kind, decision as usize);
        if decision.should_send() {
            send_control_to_peer(
                ctx.cfg.probe.node_id,
                adj,
                ctx.adj_sockets,
                ctx.down_tx_ifaces,
                ctx.incoming,
                ctx.edge_tx_db,
                ctx.active_outbound,
                fwd,
                ControlTxPath::Relay,
                ctx.ctrl_counters,
            )
            .await;
        }
    }
}

/// N1: Single shared handler for all incoming probe, MTU-probe, EdgeLSA, and FlexAlgo frames
/// (called from both the `rx_ch.recv()` arm and the `silent_wait_dur` drain loop).
pub(crate) async fn handle_rx_frame(
    from_peer: NodeId,
    from_tx: TransportId,
    data: Vec<u8>,
    rx_ns: i64,
    ctx: &mut RxFrameCtx<'_>,
) {
    let (pkt, is_v3, probe_interval_log2) = match ctx.identity_rt.decode_rx_frame(
        from_peer,
        &data,
        rx_ns,
        ctx.psk,
        ctx.key_cache,
        ctx.lsa_db,
        ctx.flex_rt,
        ctx.edge_tx_db,
        ctx.wg_nat,
    ) {
        RxDecodeOutcome::Ok {
            pkt,
            is_v3,
            probe_interval_log2,
        } => (pkt, is_v3, probe_interval_log2),
        RxDecodeOutcome::StructureLsa(sp) => {
            // W5 #2: Verified StructureLsa from `from_peer` proves `from_peer` holds this version.
            ctx.identity_rt
                .structure_db
                .record_peer_acked(from_peer, sp.origin, sp.boot_epoch, sp.seq);
            // A3: Always emit per-hop StructureAck back to sender when verified; accept & relay if newer.
            if let Some(adj) = ctx.adj_map.get(&from_peer) {
                if let Some(ack_wire) = ctx.identity_rt.build_structure_ack_wire(
                    from_peer,
                    *ctx.boot_epoch,
                    sp.origin,
                    sp.boot_epoch,
                    sp.seq,
                    ctx.base_lsa_caps,
                ) {
                    send_control_to_peer(
                        ctx.cfg.probe.node_id,
                        adj,
                        ctx.adj_sockets,
                        ctx.down_tx_ifaces,
                        ctx.incoming,
                        ctx.edge_tx_db,
                        ctx.active_outbound,
                        &ack_wire,
                        ControlTxPath::Origin,
                        ctx.ctrl_counters,
                    )
                    .await;
                }
            }
            if sp.origin != ctx.cfg.probe.node_id
                && ctx.identity_rt.structure_db.accept(sp.clone(), data.clone(), rx_ns)
            {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Accepted);
                if ctx.lsa_db.apply_structure_metadata(&sp) {
                    // Gate W4 P2-12: Keep RelayView incrementally synchronized when StructureLsa
                    // patches LsaDb so sec_tick avoids an O(N^2) full rebuild.
                    ctx.relay_view.apply_origin(
                        ctx.cfg.probe.node_id,
                        sp.origin,
                        ctx.last_sent_entries,
                        ctx.lsa_db,
                    );
                }
                let mut fwd = data;
                if veer_common::decrement_v3_ttl_in_place(&mut fwd).is_some() {
                    relay_frame_to_peers(
                        ctx,
                        ControlFrameKind::EdgeLsa,
                        sp.origin,
                        from_peer,
                        sp.boot_epoch,
                        RelayClass::Urgent,
                        &fwd,
                        false,
                    )
                    .await;
                    let fwd_arc: std::sync::Arc<[u8]> = std::sync::Arc::from(fwd.as_slice());
                    for adj in &ctx.cfg.probe.adjacencies {
                        if adj.peer_id != from_peer && adj.peer_id != sp.origin {
                            let rtt_ms = ctx
                                .incoming
                                .get(&(adj.peer_id, TransportId::PRIMARY))
                                .and_then(|s| s.indep_rtt_ms())
                                .unwrap_or(50.0);
                            ctx.identity_rt.structure_db.track_pending_ack(
                                adj.peer_id,
                                sp.origin,
                                sp.boot_epoch,
                                sp.seq,
                                std::sync::Arc::clone(&fwd_arc),
                                rtt_ms,
                                rx_ns,
                            );
                        }
                    }
                }
            }
            return;
        }
        RxDecodeOutcome::MetricLsa(mp) => {
            if mp.origin != ctx.cfg.probe.node_id {
                // W5 #2: When a MetricLsa arrives for an origin with no StructureLsa, send a
                // targeted ranged CSNP `[origin, origin]` back to `from_peer` (<= 1/s per origin).
                if ctx.identity_rt.structure_db.get(mp.origin).is_none() {
                    if let Some(adj) = ctx.adj_map.get(&from_peer) {
                        if let Some(csnp_wire) = ctx.identity_rt.maybe_build_targeted_csnp_request(
                            from_peer,
                            mp.origin,
                            *ctx.boot_epoch,
                            ctx.base_lsa_caps,
                            rx_ns,
                        ) {
                            send_control_to_peer(
                                ctx.cfg.probe.node_id,
                                adj,
                                ctx.adj_sockets,
                                ctx.down_tx_ifaces,
                                ctx.incoming,
                                ctx.edge_tx_db,
                                ctx.active_outbound,
                                &csnp_wire,
                                ControlTxPath::Origin,
                                ctx.ctrl_counters,
                            )
                            .await;
                        }
                    }
                }
                // P1-6: Never fabricate a verified 1420 B MTU or borrow local caps when
                // StructureLsa is absent; use conservative 1280 B unverified MTU and mp.caps16.
                let st_opt = ctx.identity_rt.structure_db.get(mp.origin).map(|s| &s.packet);
                let caps = st_opt
                    .map(|s| ((s.caps16 & 0x000f) as u8) | veer_common::LSA_CAP_V3_READY)
                    .unwrap_or(((mp.caps16 & 0x000f) as u8) | veer_common::LSA_CAP_V3_READY);
                let attr_gen16 = st_opt.map(|s| s.attr_gen16).unwrap_or(0);
                let mut slopes = Vec::with_capacity(mp.entries.len());
                let synth_entries: Vec<veer_common::EdgeLsaEntry> = mp
                    .entries
                    .iter()
                    .map(|m| {
                        slopes.push(m.baseline_slope_ns_per_s);
                        let se = st_opt.and_then(|s| s.entries.iter().find(|e| e.peer_id == m.peer_id));
                        let (eff_mtu, cap_x10, flags) = match se {
                            Some(e) => (
                                e.effective_mtu,
                                e.capacity_mbps_x10.min(u16::MAX as u32) as u16,
                                (u16::from(m.flags) & !veer_common::LSA_FLAG_MTU_VERIFIED)
                                    | (u16::from(e.flags) & veer_common::LSA_FLAG_MTU_VERIFIED),
                            ),
                            None => (
                                1280,
                                0,
                                u16::from(m.flags) & !veer_common::LSA_FLAG_MTU_VERIFIED,
                            ),
                        };
                        veer_common::EdgeLsaEntry {
                            peer_id: m.peer_id,
                            flags,
                            peer_epoch: m.peer_epoch,
                            raw_offset_ns: m.raw_offset_ns,
                            baseline_offset_ns: m.baseline_offset_ns,
                            p95_offset_ns: m.p95_offset_ns,
                            jitter_us: m.jitter_us,
                            loss_long_ppm: m.loss_long_ppm,
                            loss_short_ppm: m.loss_short_ppm,
                            capacity_mbps_x10: cap_x10,
                            residual_mbps_x10: m.residual_mbps_x10.min(u16::MAX as u32) as u16,
                            effective_mtu: eff_mtu,
                            attr_gen16,
                            indep_rtt_us: m.indep_rtt_us,
                        }
                    })
                    .collect();
                let synth_lsa = veer_common::EdgeLsaPacket {
                    origin: mp.origin,
                    ttl: mp.ttl,
                    boot_epoch: mp.boot_epoch,
                    lsa_seq: mp.seq as u64,
                    frag_idx: mp.frag_idx,
                    frag_cnt: mp.frag_cnt,
                    caps,
                    entries: synth_entries,
                };
                // P1-5: Same delay-jump & urgent classification as EdgeLsa!
                let has_delay_jump = synth_lsa.entries.iter().any(|e| {
                    let new_exc = e.raw_offset_ns as i128 - e.baseline_offset_ns as i128;
                    if new_exc < 20_000_000 {
                        return false;
                    }
                    let prev_exc = ctx
                        .lsa_db
                        .prev_entry_excursion_ns(synth_lsa.origin, e.peer_id)
                        .unwrap_or(0);
                    prev_exc < 20_000_000 || (new_exc - prev_exc) >= 20_000_000
                });
                let urgent_lsa = is_edge_lsa_urgent(&synth_lsa, ctx.lsa_db, has_delay_jump);
                // P1-3 + W5 #1 (Rule E5 + W3): Lengthen-only per-fragment V3 TTL =
                // max(3 * max(local, advertised), lsa_ttl_s), never shortening below local.
                let v3_ttl_s = veer_common::effective_metric_lsa_ttl_s(
                    ctx.cfg.metric_refresh_s,
                    ctx.cfg.probe.lsa_ttl_s,
                    mp.refresh_hint_2s,
                );
                let v3_ttl_ns = (v3_ttl_s as i64).saturating_mul(1_000_000_000);
                // P2-5: Only count Accepted & relay when LsaDb accepts the MetricLsa.
                match ctx
                    .lsa_db
                    .accept_v3_metric_lsa(synth_lsa.clone(), rx_ns, v3_ttl_ns, slopes)
                {
                    veer_common::FloodAcceptOutcome::Accepted => {
                        ctx.ctrl_counters
                            .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Accepted);
                        if has_delay_jump {
                            *ctx.urgent_delay_lsa_rx = true;
                        }
                        ctx.relay_view.apply_origin(
                            ctx.cfg.probe.node_id,
                            mp.origin,
                            ctx.last_sent_entries,
                            ctx.lsa_db,
                        );
                        let mut fwd = data;
                        if veer_common::decrement_v3_ttl_in_place(&mut fwd).is_some() {
                            let class = if urgent_lsa {
                                RelayClass::Urgent
                            } else {
                                RelayClass::Telemetry
                            };
                            relay_frame_to_peers(
                                ctx,
                                ControlFrameKind::EdgeLsa,
                                mp.origin,
                                from_peer,
                                mp.boot_epoch,
                                class,
                                &fwd,
                                false,
                            )
                            .await;
                        }
                        // Trigger immediate urgent failover if MetricLsa carries LINK_DOWN / IFACE_DOWN.
                        if synth_lsa
                            .entries
                            .iter()
                            .any(|e| (e.flags & (LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN)) != 0)
                        {
                            *ctx.urgent_delay_lsa_rx = true;
                        }
                    }
                    veer_common::FloodAcceptOutcome::CapacityRejected => {
                        ctx.ctrl_counters
                            .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Rejected);
                    }
                    veer_common::FloodAcceptOutcome::Duplicate
                    | veer_common::FloodAcceptOutcome::Older => {
                        ctx.ctrl_counters
                            .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Duplicate);
                    }
                }
            }
            return;
        }
        RxDecodeOutcome::Csnp(csnp) => {
            if csnp.src == from_peer
                && csnp.dst == ctx.cfg.probe.node_id
                && ctx.identity_rt.accept_csnp_seq(csnp.src, csnp.boot_epoch, csnp.seq)
            {
                let repairs = ctx.identity_rt.structure_db.diff_csnp_missing_for_peer(&csnp);
                if let Some(adj) = ctx.adj_map.get(&from_peer) {
                    for wire in repairs {
                        send_control_to_peer(
                            ctx.cfg.probe.node_id,
                            adj,
                            ctx.adj_sockets,
                            ctx.down_tx_ifaces,
                            ctx.incoming,
                            ctx.edge_tx_db,
                            ctx.active_outbound,
                            &wire,
                            ControlTxPath::Relay,
                            ctx.ctrl_counters,
                        )
                        .await;
                    }
                }
            }
            return;
        }
        RxDecodeOutcome::StructureAck(ack) => {
            if ack.src == from_peer && ack.dst == ctx.cfg.probe.node_id {
                // Gate W1 P2-4: ignore ACKs referencing origins not active in VerifiedRegistry
                // so a neighbor cannot pollute acked_hw or starve targeted CSNP budgets.
                let origin_active = ctx.identity_rt.registry.as_ref().is_none_or(|r| {
                    matches!(
                        r.lookup(ack.acked_origin),
                        veer_common::RegistryLookup::Active(_)
                    )
                });
                if !origin_active {
                    return;
                }
                let _ = ctx.identity_rt.structure_db.on_ack(&ack);
                // W5 #2: If peer's StructureAck reveals a newer version of `acked_origin` than we
                // hold locally (missing or sequence gap), send a targeted ranged CSNP `[o, o]`.
                if ack.acked_origin != ctx.cfg.probe.node_id {
                    let peer_newer = match ctx.identity_rt.structure_db.get(ack.acked_origin) {
                        None => true,
                        Some(st) => {
                            (ack.acked_boot_epoch, ack.acked_seq)
                                > (st.packet.boot_epoch, st.packet.seq)
                        }
                    };
                    if peer_newer {
                        if let Some(adj) = ctx.adj_map.get(&from_peer) {
                            if let Some(csnp_wire) = ctx.identity_rt.maybe_build_targeted_csnp_request(
                                from_peer,
                                ack.acked_origin,
                                *ctx.boot_epoch,
                                ctx.base_lsa_caps,
                                rx_ns,
                            ) {
                                send_control_to_peer(
                                    ctx.cfg.probe.node_id,
                                    adj,
                                    ctx.adj_sockets,
                                    ctx.down_tx_ifaces,
                                    ctx.incoming,
                                    ctx.edge_tx_db,
                                    ctx.active_outbound,
                                    &csnp_wire,
                                    ControlTxPath::Origin,
                                    ctx.ctrl_counters,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            return;
        }
        RxDecodeOutcome::DuplicateV3 => {
            // P1-2: Acknowledge duplicate StructureLsa copies using our already-verified stored
            // version (zero Ed25519 crypto) so relaying peers stop retransmitting 5x.
            if data.first() == Some(&veer_common::PROTOCOL_VERSION_V3)
                && data.get(2) == Some(&(veer_common::MsgType::StructureLsa as u8))
            {
                if let Ok((hdr, _, _)) = veer_common::parse_v3_header(&data) {
                    if let Some(st) = ctx.identity_rt.structure_db.get(hdr.node_id) {
                        let stored_ver = (st.packet.boot_epoch, st.packet.seq);
                        if stored_ver >= (hdr.boot_epoch, hdr.seq) {
                            let (ack_orig, ack_ep, ack_seq) =
                                (st.packet.origin, st.packet.boot_epoch, st.packet.seq);
                            if let Some(adj) = ctx.adj_map.get(&from_peer) {
                                if let Some(ack_wire) = ctx.identity_rt.build_structure_ack_wire(
                                    from_peer,
                                    *ctx.boot_epoch,
                                    ack_orig,
                                    ack_ep,
                                    ack_seq,
                                    ctx.base_lsa_caps,
                                ) {
                                    send_control_to_peer(
                                        ctx.cfg.probe.node_id,
                                        adj,
                                        ctx.adj_sockets,
                                        ctx.down_tx_ifaces,
                                        ctx.incoming,
                                        ctx.edge_tx_db,
                                        ctx.active_outbound,
                                        &ack_wire,
                                        ControlTxPath::Origin,
                                        ctx.ctrl_counters,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
            if let Some(kind) = ControlFrameKind::from_wire_frame(&data) {
                if kind.is_flooded() {
                    ctx.ctrl_counters.record_rx(kind, ControlRxResult::Duplicate);
                }
            }
            return;
        }
        RxDecodeOutcome::Rejected => {
            ctx.counters.auth_failures += 1;
            if let Some(kind) = ControlFrameKind::from_wire_frame(&data) {
                if kind.is_flooded() {
                    ctx.ctrl_counters.record_rx(kind, ControlRxResult::Rejected);
                }
            }
            return;
        }
    };
    match pkt {
        Packet::Probe(p) => {
            if p.src != from_peer || p.dst != ctx.cfg.probe.node_id {
                ctx.counters.auth_failures += 1;
                return;
            }
            if p.probe_tx_id != 0 && p.probe_tx_id != from_tx.get() {
                ctx.counters.transport_id_mismatch += 1;
                ctx.tx_tracker.record_mismatch(from_peer);
                return;
            }
            let st = ctx
                .incoming
                .entry((p.src, from_tx))
                .or_insert_with(|| IncomingEdgeStats::new(ctx.cfg.probe.ewma_alpha, ctx.cfg.probe.probe_interval_ms));
            st.set_peer_probe_interval_log2(if is_v3 { probe_interval_log2 } else { 0 });
            st.peer_pin_requested = (p.flags & veer_common::PROBE_FLAG_PIN_REQ) != 0;
            let pr = st.epoch_resets;
            let ps = st.stale_epoch_drops;
            let was_down = st.link_down;
            let was_never_heard = st.rx_count == 0;
            if !st.record_probe(
                p.boot_epoch,
                p.seq,
                p.tx_mono_raw_ns,
                rx_ns,
                *ctx.boot_epoch,
                p.echo_peer_epoch,
                p.echo_seq,
                p.echo_dwell_ns,
            ) {
                if st.stale_epoch_drops > ps {
                    ctx.counters.stale_epoch_drops += 1;
                } else {
                    ctx.counters.replay_drops += 1;
                }
            } else {
                // Record active_tx_id and clean mismatch recovery only AFTER replay/epoch check succeeds.
                ctx.tx_tracker.record_probe_active_tx(from_peer, p.active_tx_id);
                ctx.tx_tracker.record_clean_probe(from_peer);
                // On v3 only a pair-MAC probe may move our epoch: any PSK holder can sign a v2 one.
                let echo = if is_v3 || ctx.identity_rt.active_epoch() == ActiveWireEpoch::V2 {
                    p.echo_peer_epoch
                } else {
                    0
                };
                if let Some(ep) = epoch_above_echo(*ctx.boot_epoch, echo, now_unix_ms() / 1000) {
                    eprintln!(
                        "WARN peer {from_peer} remembers boot epoch {} above ours ({}); wall clock was set back, continuing at {ep}",
                        p.echo_peer_epoch, *ctx.boot_epoch
                    );
                    *ctx.boot_epoch = ep;
                    ctx.identity_rt.reoriginate_on_next_tick();
                    ctx.identity_rt.on_local_boot_epoch_bump();
                }
                if (was_down || was_never_heard) && !st.link_down {
                    if was_down {
                        st.reset_ewma_for_recovery();
                    }
                    if let Some(mst) = ctx.mtu_states.get_mut(&(p.src, from_tx)) {
                        mst.reset_search_on_recovery();
                    }
                    ctx.silent_down_peers.remove(&p.src);
                    ctx.silent_since_ns.remove(&p.src);
                    ctx.plr_notified_silent.remove(&p.src);
                }
                let ref_tx = ctx.tx_tracker.active_ref_tx(p.src);
                if from_tx == ref_tx && st.check_fast_attack() {
                    *ctx.fast_attack_triggered = true;
                }
            }
            if st.epoch_resets > pr {
                // The peer restarted and lost our LSAs; on v3 the next refresh may be 30 s away.
                ctx.identity_rt.reoriginate_on_next_tick();
            }
            let ref_tx = ctx.tx_tracker.active_ref_tx(p.src);
            if from_tx == ref_tx && st.epoch_resets > pr {
                *ctx.counters.peer_epoch_resets.entry(p.src).or_insert(0) += 1;
                if !ctx.pending_reset_nodes.contains(&p.src) {
                    ctx.pending_reset_nodes.push(p.src);
                }
            }
        }
        Packet::MtuProbe(mp) => {
            if mp.src != from_peer || mp.dst != ctx.cfg.probe.node_id {
                return;
            }
            if mp.is_ack {
                if let Some(st) = ctx.mtu_states.get_mut(&(mp.src, from_tx)) {
                    if st.on_ack(*ctx.boot_epoch, mp.echo_epoch, mp.seq, mp.probe_size) {
                        if let Some(tx) = ctx.adj_map.get(&mp.src).and_then(|a| a.transport_by_id(from_tx)) {
                            ctx.counters
                                .adj_effective_mtu
                                .insert((mp.src, tx.iface.clone()), st.effective_mtu);
                            ctx.counters
                                .adj_mtu_verified
                                .insert((mp.src, tx.iface), st.verified);
                        }
                    }
                }
            } else if let Some(tx) = ctx.adj_map.get(&mp.src).and_then(|a| a.transport_by_id(from_tx)) {
                let ack = MtuProbePacket {
                    is_ack: true,
                    src: ctx.cfg.probe.node_id,
                    dst: mp.src,
                    boot_epoch: *ctx.boot_epoch,
                    seq: mp.seq,
                    probe_size: mp.probe_size,
                    echo_epoch: mp.boot_epoch,
                };
                if let Ok(v2_wire) = encode_mtu_probe(&ack, ctx.psk) {
                    let wire = ctx
                        .identity_rt
                        .wrap_origin_p2p_v2(mp.src, v2_wire, ctx.base_lsa_caps, 0);
                    if let Some(sock) = ctx.adj_sockets.get(&(mp.src, from_tx)) {
                        if let Ok(sent) = sock
                            .send_to(&wire, SocketAddrV4::new(tx.remote_addr, tx.remote_port))
                            .await
                        {
                            ctx.ctrl_counters
                                .record_tx(ControlFrameKind::MtuProbe, ControlTxPath::Origin, sent);
                        }
                    }
                }
            }
        }
        Packet::EdgeLsa(lsa) => {
            if lsa.origin == ctx.cfg.probe.node_id {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Rejected);
                return;
            }
            let has_delay_jump = lsa.entries.iter().any(|e| {
                let new_exc = e.raw_offset_ns as i128 - e.baseline_offset_ns as i128;
                if new_exc < 20_000_000 {
                    return false;
                }
                let prev_exc = ctx
                    .lsa_db
                    .prev_entry_excursion_ns(lsa.origin, e.peer_id)
                    .unwrap_or(0);
                prev_exc < 20_000_000 || (new_exc - prev_exc) >= 20_000_000
            });
            let urgent_lsa = is_edge_lsa_urgent(&lsa, ctx.lsa_db, has_delay_jump);
            // Exempt v3-wrapped EdgeLsas must NOT shorten a veer/v3 origin's TTL back to the
            // 10 s v2 `lsa_ttl_s`, because v3 origins refresh steady state on `metric_refresh_s`.
            let (frag_ttl_ns, carried_slopes) = if is_v3 {
                let local_v3_s = veer_common::effective_metric_lsa_ttl_s(
                    ctx.cfg.metric_refresh_s,
                    ctx.cfg.probe.lsa_ttl_s,
                    0,
                );
                let local_v3_ns = (local_v3_s as i64).saturating_mul(1_000_000_000);
                // Gate W4 P2-11: Carry over per-peer A2 drift slopes across exempt v3 EdgeLsas.
                let slopes = ctx
                    .lsa_db
                    .existing_slopes_for_entries(lsa.origin, &lsa.entries);
                (local_v3_ns.max(ctx.lsa_db.origin_max_ttl_ns(lsa.origin)), slopes)
            } else {
                (
                    (ctx.cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000),
                    Vec::new(),
                )
            };
            match ctx
                .lsa_db
                .accept_detailed_with_meta(lsa.clone(), rx_ns, frag_ttl_ns, carried_slopes)
            {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Accepted);
                    if has_delay_jump {
                        *ctx.urgent_delay_lsa_rx = true;
                    }
                    // H9 + Opus W3 P1-1/P2-8: Update RelayView incrementally on EVERY accepted
                    // EdgeLsa so `last_lsa_gen` never skips non-urgent origins and sec_tick skips O(N^2) rebuilds.
                    ctx.relay_view.apply_origin(
                        ctx.cfg.probe.node_id,
                        lsa.origin,
                        ctx.last_sent_entries,
                        ctx.lsa_db,
                    );
                    let mut fwd = data;
                    if decrement_frame_ttl_in_place(&mut fwd, is_v3, decrement_lsa_ttl_in_place).is_some() {
                        let class = if urgent_lsa {
                            RelayClass::Urgent
                        } else {
                            RelayClass::Telemetry
                        };
                        relay_frame_to_peers(
                            ctx,
                            ControlFrameKind::EdgeLsa,
                            lsa.origin,
                            from_peer,
                            lsa.boot_epoch,
                            class,
                            &fwd,
                            false,
                        )
                        .await;
                    }
                // P0-1: Bidirectional pruning ONLY on `LSA_FLAG_IFACE_DOWN` (admin/carrier down);
                // `LSA_FLAG_LINK_DOWN` alone prunes strictly the reported incoming edge `(peer -> origin)`.
                // Under shared-fate local uplink congestion, suppress immediate urgent failover on
                // remote probe-timeout `LSA_FLAG_LINK_DOWN` for `(my_id -> origin)` (carrier
                // `LSA_FLAG_IFACE_DOWN` still fails over immediately).
                let my_id = ctx.cfg.probe.node_id;
                let hard_down = crate::compute::collect_hard_down_peers(
                    my_id,
                    &ctx.cfg.probe.adjacencies,
                    ctx.lsa_db,
                    ctx.prev_down_peers,
                    ctx.silent_since_ns,
                    rx_ns,
                    ctx.long_silent_thr_ns,
                );
                let mut down_edges = BTreeSet::new();
                for e in &lsa.entries {
                    if (e.flags & LSA_FLAG_LINK_DOWN) != 0 {
                        let is_local_probe_timeout =
                            e.peer_id == my_id && (e.flags & LSA_FLAG_IFACE_DOWN) == 0;
                        let suppress = is_local_probe_timeout
                            && !hard_down.contains(&lsa.origin)
                            && crate::compute::detect_local_uplink_congestion_live(
                                my_id,
                                &ctx.cfg.probe.adjacencies,
                                ctx.lsa_db,
                                ctx.incoming,
                                |pid| ctx.tx_tracker.active_ref_tx(pid),
                                &hard_down,
                                ctx.silent_down_peers,
                                Some(lsa.origin),
                            );
                        if !suppress {
                            down_edges.insert(EdgeKey::new(e.peer_id, lsa.origin));
                        }
                    }
                    if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 {
                        down_edges.insert(EdgeKey::new(lsa.origin, e.peer_id));
                    }
                }
                if !down_edges.is_empty() {
                    let mut newly_down_edge = false;
                    for de in &down_edges {
                        if let Some(ge) = ctx.last_graph.edges.get_mut(de) {
                            if !ge.link_down {
                                ge.link_down = true;
                                newly_down_edge = true;
                            }
                        }
                    }
                    let any_policy_hit = ctx.policies.iter().any(|p| {
                        p.sm.active.as_ref().is_some_and(|cur| {
                            cur.hops
                                .windows(2)
                                .any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])))
                        })
                    });
                    if !newly_down_edge && !any_policy_hit {
                        return;
                    }
                    *ctx.topology_gen = ctx.topology_gen.wrapping_add(1);
                    let mut all_down = ctx.prev_down_peers.clone();
                    for pid in ctx.silent_down_peers.iter() {
                        all_down.insert(*pid);
                    }
                    let mono_s = (rx_ns / 1_000_000_000).max(0) as u64;
                    let mut plans = Vec::new();
                    let mut cached_dense: Option<(veer_cspf::DenseGraph, SingleSourceCache)> = None;
                    for (pidx, p) in ctx.policies.iter().enumerate() {
                        if let Some(cur) = p.sm.active.clone() {
                            let hit = cur
                                .hops
                                .windows(2)
                                .any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])));
                            if !hit {
                                continue;
                            }
                            let req_mtu = crate::compute::required_underlay_mtu_for_policy(
                                &p.rule,
                                ctx.cfg.default_backend,
                            );
                            let bk_ok = p
                                .backup
                                .as_ref()
                                .filter(|bk| {
                                    bk.hops.len() >= 2
                                        && (req_mtu == 0 || bk.min_verified_mtu >= req_mtu)
                                        && !all_down.contains(&bk.hops[1])
                                        && !bk
                                            .hops
                                            .windows(2)
                                            .any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])))
                                })
                                .cloned();
                            let cand = bk_ok.or_else(|| {
                                let max_h = veer_dataplane::effective_max_hops(
                                    p.rule.backend.unwrap_or(ctx.cfg.default_backend),
                                    ctx.backend_ctx.max_usid_containers >= 2,
                                );
                                let cap_pen = crate::compute::soft_cap_penalty_for_objective(
                                    p.rule.objective,
                                    p.rule.min_capacity_mbps,
                                    p.rule.low_capacity_penalty_ms,
                                );
                                match p.rule.objective {
                                    ObjectiveKind::MinLatency => {
                                        let (dg, cc) = cached_dense.get_or_insert_with(|| {
                                            (ctx.last_graph.to_dense(), SingleSourceCache::new())
                                        });
                                        solve_color10_cached_mtu_pen(
                                            ctx.last_graph,
                                            dg,
                                            cc,
                                            ctx.cfg.probe.node_id,
                                            p.rule.endpoint,
                                            max_h,
                                            p.rule.max_loss_ratio,
                                            true,
                                            req_mtu,
                                            cap_pen,
                                        )
                                        .map(|(pa, _)| pa)
                                    }
                                    ObjectiveKind::WidestPath => {
                                        let (dg, cc) = cached_dense.get_or_insert_with(|| {
                                            (ctx.last_graph.to_dense(), SingleSourceCache::new())
                                        });
                                        solve_color20_cached_mtu(
                                            ctx.last_graph,
                                            dg,
                                            cc,
                                            ctx.cfg.probe.node_id,
                                            p.rule.endpoint,
                                            max_h,
                                            p.rule.min_capacity_mbps,
                                            p.rule.max_loss_ratio,
                                            p.rule.use_residual_bw,
                                            req_mtu,
                                        )
                                        .map(|w| w.path)
                                    }
                                    ObjectiveKind::DisjointPair => {
                                        let (dg, cc) = cached_dense.get_or_insert_with(|| {
                                            (ctx.last_graph.to_dense(), SingleSourceCache::new())
                                        });
                                        solve_color30_cached_mtu_pen(
                                            ctx.last_graph,
                                            dg,
                                            cc,
                                            ctx.cfg.probe.node_id,
                                            p.rule.endpoint,
                                            max_h,
                                            p.rule.max_loss_ratio,
                                            req_mtu,
                                            cap_pen,
                                        )
                                        .map(|pair| pair.primary)
                                    }
                                    ObjectiveKind::FlexAlgo => None,
                                }
                            });
                            if let Some(chosen) = cand {
                                if chosen.hops != cur.hops {
                                    plans.push((pidx, cur, chosen));
                                }
                            }
                        }
                    }
                    if ctx.allow_writes {
                        eprintln!(
                            "URGENT_LSA rx origin={} down_edges={down_edges:?} plans={}",
                            lsa.origin,
                            plans.len()
                        );
                        let _ = apply_failovers_batch_2pc(
                            ctx.programmer,
                            ctx.backend_ctx,
                            ctx.cfg,
                            ctx.policies,
                            plans,
                            "urgent_lsa_failover",
                            mono_s,
                            ctx.events,
                            ctx.shipper,
                            ctx.verify_errors,
                            ctx.apply_errors,
                            ctx.events_gen,
                        );
                    }
                }
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Rejected);
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Duplicate);
                }
            }
        }
        Packet::FlexAlgo(fa) => {
            // Stage 6A/6B: Deduplicate, store, and flood authenticated MsgType 5 FAD-digest adverts (algo 128..=255).
            if fa.origin == ctx.cfg.probe.node_id || fa.algo < 128 {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::FlexAlgo, ControlRxResult::Rejected);
                return;
            }
            match ctx.flex_rt.accept_advert_detailed(&fa, rx_ns) {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::FlexAlgo, ControlRxResult::Accepted);
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::FlexAlgo, ControlRxResult::Rejected);
                    return;
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::FlexAlgo, ControlRxResult::Duplicate);
                    return;
                }
            }
            let mut fwd = data;
            if decrement_frame_ttl_in_place(
                &mut fwd,
                is_v3,
                veer_common::decrement_flex_algo_ttl_in_place,
            )
            .is_some()
            {
                relay_frame_to_peers(
                    ctx,
                    ControlFrameKind::FlexAlgo,
                    fa.origin,
                    from_peer,
                    fa.boot_epoch,
                    RelayClass::FlexConsistency,
                    &fwd,
                    false,
                )
                .await;
            }
        }
        Packet::EdgeAttr(ea) => {
            // Stage 6B: Deduplicate, store, and flood owner-originated MsgType 8 EdgeAttr packets.
            if ea.origin == ctx.cfg.probe.node_id {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::EdgeAttr, ControlRxResult::Rejected);
                return;
            }
            match ctx.flex_rt.accept_edge_attr_detailed(&ea, rx_ns) {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeAttr, ControlRxResult::Accepted);
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeAttr, ControlRxResult::Rejected);
                    return;
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeAttr, ControlRxResult::Duplicate);
                    return;
                }
            }
            let mut fwd = data;
            if decrement_frame_ttl_in_place(&mut fwd, is_v3, decrement_edge_attr_ttl_in_place).is_some() {
                relay_frame_to_peers(
                    ctx,
                    ControlFrameKind::EdgeAttr,
                    ea.origin,
                    from_peer,
                    ea.boot_epoch,
                    RelayClass::FlexConsistency,
                    &fwd,
                    false,
                )
                .await;
            }
        }
        Packet::EndpointObserve(eo) => {
            if eo.origin == ctx.cfg.probe.node_id {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::EndpointObserve, ControlRxResult::Rejected);
                return;
            }
            match ctx.wg_nat.accept_observe_detailed(&eo, rx_ns) {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EndpointObserve, ControlRxResult::Accepted);
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EndpointObserve, ControlRxResult::Rejected);
                    return;
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EndpointObserve, ControlRxResult::Duplicate);
                    return;
                }
            }
            let mut fwd = data;
            if decrement_frame_ttl_in_place(&mut fwd, is_v3, decrement_endpoint_observe_ttl_in_place).is_some() {
                relay_frame_to_peers(
                    ctx,
                    ControlFrameKind::EndpointObserve,
                    eo.origin,
                    from_peer,
                    eo.boot_epoch,
                    RelayClass::NatSignal,
                    &fwd,
                    false,
                )
                .await;
            }
        }
        Packet::PunchCoord(pc) => {
            if pc.origin == ctx.cfg.probe.node_id {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::PunchCoord, ControlRxResult::Rejected);
                return;
            }
            match ctx.wg_nat.accept_punch_coord_detailed(&pc, rx_ns) {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::PunchCoord, ControlRxResult::Accepted);
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::PunchCoord, ControlRxResult::Rejected);
                    return;
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::PunchCoord, ControlRxResult::Duplicate);
                    return;
                }
            }
            if pc.dst_node == ctx.cfg.probe.node_id {
                if ctx.cfg.nat_role == veer_common::NatRole::Disabled || !ctx.allow_writes {
                    return;
                }
                let mono_s = (rx_ns / 1_000_000_000).max(0) as u64;
                if let Some(ref mut client) = ctx.wg_client {
                    let (local_pk, kernel_ep, kernel_hs_age, pk_str) = ctx
                        .cfg
                        .probe
                        .adjacencies
                        .iter()
                        .find(|a| a.peer_id == pc.origin)
                        .and_then(|a| {
                            for tx in a.resolved_transports() {
                                let Some(pk_s) = tx.wg_public_key.as_deref() else { continue };
                                let Ok(pk) = veer_common::parse_wg_key_32(pk_s) else { continue };
                                if veer_common::wg_pubkey_hash16(&pk) != pc.initiator_pubkey_hash {
                                    continue;
                                }
                                let dev = client.get_device(&tx.iface).ok()?;
                                let peer = dev.peers.get(&pk)?;
                                return Some((
                                    dev.public_key,
                                    peer.endpoint,
                                    peer.last_handshake_age_s,
                                    pk_s.to_string(),
                                ));
                            }
                            None
                        })
                        .unwrap_or((None, None, None, String::new()));
                    if let Some((ifname, pk, ep)) = ctx.wg_nat.validate_inbound_punch(
                        ctx.cfg,
                        &pc,
                        local_pk,
                        kernel_hs_age,
                        mono_s,
                    ) {
                        if let Err(e) = ctx.wg_nat.persist_original_if_needed(
                            ctx.cfg.wg_state_path.as_deref(),
                            &ifname,
                            &pk_str,
                            kernel_ep,
                        ) {
                            eprintln!("WARN wg persist failed on inbound punch (refusing mutation): {e}");
                            ctx.wg_nat.netlink_errors += 1;
                            return;
                        }
                        match client.set_peer_endpoint(&ifname, &pk, ep) {
                            Ok(()) => {
                                ctx.wg_nat.endpoint_updates += 1;
                                ctx.wg_nudge_peers.push(pc.origin);
                            }
                            Err(_) => ctx.wg_nat.netlink_errors += 1,
                        }
                    }
                }
                return;
            }
            let mut fwd = data;
            if decrement_frame_ttl_in_place(&mut fwd, is_v3, decrement_punch_coord_ttl_in_place).is_some() {
                relay_frame_to_peers(
                    ctx,
                    ControlFrameKind::PunchCoord,
                    pc.origin,
                    from_peer,
                    pc.boot_epoch,
                    RelayClass::NatSignal,
                    &fwd,
                    false,
                )
                .await;
            }
        }
        Packet::EdgeTransport(et) => {
            // v0.4.0 + v0.5.0: Deduplicate, store, and capability-gated demand relay MsgType 9.
            if et.origin == ctx.cfg.probe.node_id {
                ctx.ctrl_counters
                    .record_rx(ControlFrameKind::EdgeTransport, ControlRxResult::Rejected);
                return;
            }
            let urgent_et = is_edge_transport_urgent(&et, ctx.edge_tx_db);
            match ctx.edge_tx_db.accept_detailed(&et, rx_ns) {
                veer_common::FloodAcceptOutcome::Accepted => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeTransport, ControlRxResult::Accepted);
                }
                veer_common::FloodAcceptOutcome::CapacityRejected => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeTransport, ControlRxResult::Rejected);
                    return;
                }
                veer_common::FloodAcceptOutcome::Duplicate | veer_common::FloodAcceptOutcome::Older => {
                    ctx.ctrl_counters
                        .record_rx(ControlFrameKind::EdgeTransport, ControlRxResult::Duplicate);
                    return;
                }
            }
            let mut fwd = data;
            if decrement_frame_ttl_in_place(&mut fwd, is_v3, decrement_edge_transport_ttl_in_place).is_some() {
                let class = if urgent_et {
                    RelayClass::Urgent
                } else {
                    RelayClass::Telemetry
                };
                relay_frame_to_peers(
                    ctx,
                    ControlFrameKind::EdgeTransport,
                    et.origin,
                    from_peer,
                    et.boot_epoch,
                    class,
                    &fwd,
                    true,
                )
                .await;
            }
        }
    }
}
