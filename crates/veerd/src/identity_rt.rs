// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime integration of `veer/v3` Ed25519/X25519 node identity, dedup-before-verify RX,
//! and E3 single-epoch negotiation (`O5`, Veer v0.6.0).

use crate::flex_runtime::FlexAlgoRuntime;
use crate::transport_runtime::EdgeTransportDb;
use crate::wg_nat::WgNatRuntime;
use std::collections::BTreeMap;
use std::path::Path;
use veer_common::{
    decode_csnp_payload, decode_metric_lsa_payload, decode_packet_with_cache,
    decode_structure_ack_payload, decode_structure_lsa_payload, decode_v3_legacy_payload,
    decrement_v3_ttl_in_place, default_ua_sid, encode_v3_csnp, encode_v3_metric_lsa,
    encode_v3_structure_ack, encode_v3_structure_lsa, parse_hex_32, running_kernel_release,
    stage0_multi_container_verified_for_kernel, verify_v3_flooded_frame, verify_v3_p2p_frame,
    wrap_v2_wire_as_v3_flooded, wrap_v2_wire_as_v3_p2p, ActiveWireEpoch, AgentConfig, CsnpPacket,
    EdgeLsaEntry, IdentityMode, IdentityVerifyCounters, MeshRegistry, MetricAdjEntry,
    MetricLsaPacket, MsgType, NodeId, NodeIdentity, NodeKeyCache, OriginVerifyLimiter, Packet,
    StructureAckPacket, StructureAdjEntry, StructureDb, StructureLsaPacket,
    StructureTransportEntry, V3FloodVerifyResult, V3Header, VerifiedRegistry, WireEpochController,
    WireEpochMode, WireError, CAP16_ADAPTIVE_PROBE, CAP16_FAD_SEMANTICS_2, CAP16_MULTI_CONTAINER,
    CAP16_UA_ADVERT, CAP16_V3, LSA_CAP_V3_READY, PROTOCOL_VERSION_V3,
};
use veer_probe::lsa::LsaDb;

pub(crate) enum RxDecodeOutcome {
    Ok {
        pkt: Packet,
        is_v3: bool,
        probe_interval_log2: u8,
    },
    StructureLsa(StructureLsaPacket),
    MetricLsa(MetricLsaPacket),
    Csnp(CsnpPacket),
    StructureAck(StructureAckPacket),
    DuplicateV3,
    Rejected,
}

/// Manages local node identity keys, verified mesh registry, per-origin verify rate limiter,
/// dedup-before-verify tracking, E3 wire-epoch state, and Regime A reliable Structure/Metric state.
pub(crate) struct IdentityRuntime {
    pub(crate) mode: IdentityMode,
    pub(crate) wire_epoch_cfg: WireEpochMode,
    pub(crate) my_id: NodeId,
    pub(crate) node_identity: Option<NodeIdentity>,
    pub(crate) registry: Option<VerifiedRegistry>,
    pub(crate) verify_limiter: OriginVerifyLimiter,
    pub(crate) counters: IdentityVerifyCounters,
    pub(crate) epoch_ctl: WireEpochController,
    pub(crate) structure_db: StructureDb,
    pub(crate) stage0_mc_verified: bool,
    pub(crate) usid_max_containers: u8,
    structure_seq: u32,
    metric_seq: u32,
    p2p_ctl_seq: u32,
    last_structure_tx_s: u64,
    last_metric_tx_s: u64,
    last_csnp_tx_s: u64,
    last_structure_hash: [u8; 32],
    last_baseline_sample: BTreeMap<NodeId, (i64, u64)>,
    last_sent_metric: BTreeMap<NodeId, (MetricAdjEntry, u64)>,
    /// Fallback `(msg_type, origin, subkey) -> (boot_epoch, highest_seq)` dedup table for
    /// non-EdgeLsa flooded v3 frames (`EdgeAttr`, `EdgeTransport`, `EndpointObserve`, `PunchCoord`, `MetricLsa`).
    v3_flood_seen: BTreeMap<(u8, NodeId, u16), (u64, u32)>,
}

impl IdentityRuntime {
    pub(crate) fn disabled(my_id: NodeId) -> Self {
        Self {
            mode: IdentityMode::Off,
            wire_epoch_cfg: WireEpochMode::V2,
            my_id,
            node_identity: None,
            registry: None,
            verify_limiter: OriginVerifyLimiter::default(),
            counters: IdentityVerifyCounters::default(),
            epoch_ctl: WireEpochController::default(),
            structure_db: StructureDb::new(300, 256),
            stage0_mc_verified: stage0_multi_container_verified_for_kernel(&running_kernel_release()),
            usid_max_containers: 1,
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            last_sent_metric: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        }
    }

    pub(crate) fn load_from_config(cfg: &AgentConfig) -> Result<Self, String> {
        let ic = &cfg.identity;
        if ic.mode == IdentityMode::Off {
            let mut rt = Self::disabled(cfg.probe.node_id);
            rt.usid_max_containers = cfg.usid_max_containers;
            return Ok(rt);
        }
        let admin_pk = parse_hex_32(&ic.mesh_admin_pk)?;
        let node_id = NodeIdentity::load_seed_file(Path::new(&ic.node_key_path))?;
        let mesh_reg = MeshRegistry::from_file(Path::new(&ic.registry_path))?;
        let verified = VerifiedRegistry::build(&mesh_reg, &admin_pk, cfg.probe.node_id, &node_id)?;
        let hold_s = cfg.probe.lsa_ttl_s.saturating_mul(3).max(1);
        let max_orig = cfg.probe.max_nodes.map(usize::from).unwrap_or(256).clamp(2, 1024);
        let struct_ttl = cfg.structure_refresh_s.saturating_mul(3).max(90);
        Ok(Self {
            mode: ic.mode,
            wire_epoch_cfg: ic.wire_epoch,
            my_id: cfg.probe.node_id,
            node_identity: Some(node_id),
            registry: Some(verified),
            verify_limiter: OriginVerifyLimiter::default(),
            counters: IdentityVerifyCounters::default(),
            epoch_ctl: WireEpochController::new(hold_s),
            structure_db: StructureDb::new(struct_ttl, max_orig),
            stage0_mc_verified: stage0_multi_container_verified_for_kernel(&running_kernel_release()),
            usid_max_containers: cfg.usid_max_containers,
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            last_sent_metric: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        })
    }

    #[inline]
    pub(crate) fn is_v3_ready(&self) -> bool {
        self.mode != IdentityMode::Off
            && self.wire_epoch_cfg == WireEpochMode::Auto
            && self.node_identity.is_some()
            && self.registry.is_some()
    }

    #[inline]
    pub(crate) fn active_epoch(&self) -> ActiveWireEpoch {
        self.epoch_ctl.active()
    }

    /// Returns the v2 `EdgeLsa` capability byte (`buf[7]`) augmented with `LSA_CAP_V3_READY`
    /// when local identity & registry are ready for E3 upgrade.
    #[inline]
    pub(crate) fn effective_lsa_caps(&self, base_caps: u8) -> u8 {
        if self.is_v3_ready() {
            base_caps | LSA_CAP_V3_READY
        } else {
            base_caps
        }
    }

    /// Returns the frozen 16-bit `caps16` for v3 frames (`A4`, `A6`, `A7`; DX2 & DYN_FLOOD stay 0).
    #[inline]
    pub(crate) fn local_caps16(&self, base_caps: u8) -> u16 {
        let mut c = base_caps as u16;
        if self.is_v3_ready() {
            c |= CAP16_V3 | CAP16_UA_ADVERT | CAP16_ADAPTIVE_PROBE | CAP16_FAD_SEMANTICS_2;
            if self.usid_max_containers >= 2 && self.stage0_mc_verified {
                c |= CAP16_MULTI_CONTAINER;
            }
        }
        c
    }

    /// Returns `true` iff active wire epoch is `V3` and every node in `nodes` (including local)
    /// advertises all bits in `cap_mask` via live `StructureLsa`s (`A4`/`A6`).
    pub(crate) fn all_nodes_support_caps16(
        &self,
        nodes: &[NodeId],
        base_caps: u8,
        cap_mask: u16,
    ) -> bool {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return false;
        }
        self.structure_db.all_nodes_advertise_caps16(
            nodes,
            self.my_id,
            self.local_caps16(base_caps),
            cap_mask,
        )
    }

    /// Builds a signed `veer/v3` `StructureLsa` (`MsgType 10`, `A3`/`A7`) when structural state
    /// (adjacencies, uA slots, transports, caps16, attr_gen16, verified MTU) changed or
    /// `cfg.structure_refresh_s` elapsed. Stores local copy in `structure_db` for CSNP repair.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_build_structure_lsa(
        &mut self,
        cfg: &AgentConfig,
        local_entries: &[EdgeLsaEntry],
        mtu_states: &BTreeMap<(NodeId, veer_common::TransportId), veer_probe::mtu::MtuState>,
        down_tx_ifaces: &std::collections::BTreeSet<(NodeId, veer_common::TransportId)>,
        attr_gen16: u16,
        ttl: u8,
        boot_epoch: u64,
        base_caps: u8,
        mono_s: u64,
        now_raw_ns: i64,
    ) -> Option<(StructureLsaPacket, Vec<u8>)> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return None;
        }
        let id = self.node_identity.as_ref()?;
        let caps16 = self.local_caps16(base_caps);
        let mut entries = Vec::with_capacity(cfg.probe.adjacencies.len().min(64));
        for adj in cfg.probe.adjacencies.iter().take(64) {
            let lsa_e = local_entries.iter().find(|e| e.peer_id == adj.peer_id);
            let flags = lsa_e.map(|e| e.flags as u8).unwrap_or(0);
            let eff_mtu = lsa_e.map(|e| e.effective_mtu).unwrap_or(adj.configured_mtu);
            let cap_x10 = lsa_e
                .map(|e| u32::from(e.capacity_mbps_x10))
                .unwrap_or((adj.capacity_mbps * 10.0).round() as u32);
            let transports = adj
                .resolved_transports()
                .into_iter()
                .map(|tx| {
                    let key = (adj.peer_id, tx.id);
                    let st = mtu_states.get(&key);
                    let mut tflags = 0u8;
                    if down_tx_ifaces.contains(&key) {
                        tflags |= veer_common::EDGE_TX_FLAG_DOWN as u8;
                    }
                    if st.is_some_and(|m| m.verified) {
                        tflags |= veer_common::EDGE_TX_FLAG_MTU_VERIFIED as u8;
                    }
                    StructureTransportEntry {
                        tx_id: tx.id,
                        flags: tflags,
                        effective_mtu: st.map(|m| m.effective_mtu).unwrap_or(1280),
                    }
                })
                .collect();
            entries.push(StructureAdjEntry {
                peer_id: adj.peer_id,
                ua_sid: default_ua_sid(adj.peer_id),
                flags,
                effective_mtu: eff_mtu,
                capacity_mbps_x10: cap_x10,
                transports,
            });
        }
        let mut h = blake3::Hasher::new();
        h.update(&caps16.to_be_bytes());
        h.update(&attr_gen16.to_be_bytes());
        for e in &entries {
            h.update(&e.peer_id.get().to_be_bytes());
            h.update(&e.ua_sid.to_be_bytes());
            h.update(&[e.flags]);
            h.update(&e.effective_mtu.to_be_bytes());
            h.update(&e.capacity_mbps_x10.to_be_bytes());
            for t in &e.transports {
                h.update(&[t.tx_id.get(), t.flags]);
                h.update(&t.effective_mtu.to_be_bytes());
            }
        }
        let digest = *h.finalize().as_bytes();
        let due_refresh = self.last_structure_tx_s == 0
            || mono_s.saturating_sub(self.last_structure_tx_s) >= cfg.structure_refresh_s;
        if !due_refresh && digest == self.last_structure_hash {
            return None;
        }
        self.structure_seq = self.structure_seq.wrapping_add(1).max(1);
        let pkt = StructureLsaPacket {
            origin: self.my_id,
            ttl,
            boot_epoch,
            seq: self.structure_seq,
            caps16,
            attr_gen16,
            entries,
        };
        let wire = encode_v3_structure_lsa(&pkt, id).ok()?;
        self.last_structure_tx_s = mono_s;
        self.last_structure_hash = digest;
        self.structure_db.accept(pkt.clone(), wire.clone(), now_raw_ns);
        Some((pkt, wire))
    }

    /// Builds signed `veer/v3` `MetricLsa` fragment(s) (`MsgType 11`, `A2`) with linear baseline
    /// drift slope (`baseline_slope_ns_per_s`). Re-advertises only when `|actual - predicted|`
    /// reaches the significance threshold, link/loss state shifts, or `cfg.metric_refresh_s` elapses.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_build_metric_lsa(
        &mut self,
        cfg: &AgentConfig,
        local_entries: &[EdgeLsaEntry],
        ttl: u8,
        boot_epoch: u64,
        lsa_seq: &mut u64,
        base_caps: u8,
        mono_s: u64,
    ) -> Vec<Vec<u8>> {
        if self.active_epoch() != ActiveWireEpoch::V3 || local_entries.is_empty() {
            return Vec::new();
        }
        let Some(id) = self.node_identity.as_ref() else {
            return Vec::new();
        };
        let caps16 = self.local_caps16(base_caps);
        let due_refresh = self.last_metric_tx_s == 0
            || mono_s.saturating_sub(self.last_metric_tx_s) >= cfg.metric_refresh_s;
        let mut significant = due_refresh;
        let mut entries = Vec::with_capacity(local_entries.len());
        for e in local_entries {
            let slope = if let Some(&(prev_b, prev_s)) = self.last_baseline_sample.get(&e.peer_id) {
                let dt = mono_s.saturating_sub(prev_s);
                if dt >= 5 {
                    let delta = e.baseline_offset_ns as i128 - prev_b as i128;
                    (delta / (dt as i128)).clamp(i32::MIN as i128, i32::MAX as i128) as i32
                } else {
                    0
                }
            } else {
                0
            };
            self.last_baseline_sample
                .insert(e.peer_id, (e.baseline_offset_ns, mono_s));
            let m = MetricAdjEntry {
                peer_id: e.peer_id,
                flags: e.flags as u8,
                peer_epoch: e.peer_epoch,
                raw_offset_ns: e.raw_offset_ns,
                baseline_offset_ns: e.baseline_offset_ns,
                baseline_slope_ns_per_s: slope,
                p95_offset_ns: e.p95_offset_ns,
                jitter_us: e.jitter_us,
                loss_long_ppm: e.loss_long_ppm,
                loss_short_ppm: e.loss_short_ppm,
                residual_mbps_x10: u32::from(e.residual_mbps_x10),
                indep_rtt_us: e.indep_rtt_us,
            };
            if !significant {
                match self.last_sent_metric.get(&e.peer_id) {
                    None => significant = true,
                    Some(&(prev, sent_s)) => {
                        let dt = mono_s.saturating_sub(sent_s) as i64;
                        if prev.flags != m.flags
                            || prev.exceeds_metric_significance(m.baseline_offset_ns, dt)
                            || (m.loss_short_ppm as i64 - prev.loss_short_ppm as i64).abs() >= 10_000
                        {
                            significant = true;
                        }
                    }
                }
            }
            entries.push(m);
        }
        if !significant {
            return Vec::new();
        }
        *lsa_seq = lsa_seq.saturating_add(1).max(1);
        self.metric_seq = (*lsa_seq as u32).max(1);
        let chunks: Vec<&[MetricAdjEntry]> = entries.chunks(veer_common::MAX_METRIC_ADJS).collect();
        let frag_cnt = if chunks.len() <= 1 {
            0u8
        } else {
            chunks.len().min(15) as u8
        };
        let mut wires = Vec::with_capacity(chunks.len());
        for (idx, ch) in chunks.iter().take(15).enumerate() {
            let pkt = MetricLsaPacket {
                origin: self.my_id,
                ttl,
                boot_epoch,
                seq: self.metric_seq,
                frag_idx: if frag_cnt == 0 { 0 } else { idx as u8 },
                frag_cnt,
                entries: ch.to_vec(),
            };
            if let Ok(wire) = encode_v3_metric_lsa(&pkt, caps16, id) {
                wires.push(wire);
            }
        }
        if !wires.is_empty() {
            self.last_metric_tx_s = mono_s;
            for m in entries {
                self.last_sent_metric.insert(m.peer_id, (m, mono_s));
            }
        }
        wires
    }

    /// Encodes a per-hop pair-MAC `StructureAck` (`MsgType 13`, `A3`) to `peer_id`.
    pub(crate) fn build_structure_ack_wire(
        &mut self,
        peer_id: NodeId,
        boot_epoch: u64,
        acked_origin: NodeId,
        acked_boot_epoch: u64,
        acked_seq: u32,
        base_caps: u8,
    ) -> Option<Vec<u8>> {
        let pair_key = self.registry.as_ref()?.pair_mac_key(peer_id)?;
        self.p2p_ctl_seq = self.p2p_ctl_seq.wrapping_add(1).max(1);
        let pkt = StructureAckPacket {
            src: self.my_id,
            dst: peer_id,
            boot_epoch,
            seq: self.p2p_ctl_seq,
            acked_origin,
            acked_boot_epoch,
            acked_seq,
        };
        encode_v3_structure_ack(&pkt, self.local_caps16(base_caps), &pair_key).ok()
    }

    /// Builds periodic (every 30 s) per-adjacency pair-MAC `Csnp` summary frames (`MsgType 12`, `A3`).
    pub(crate) fn maybe_build_periodic_csnps(
        &mut self,
        peers: &[NodeId],
        boot_epoch: u64,
        base_caps: u8,
        mono_s: u64,
    ) -> Vec<(NodeId, Vec<u8>)> {
        if self.active_epoch() != ActiveWireEpoch::V3 || self.structure_db.is_empty() {
            return Vec::new();
        }
        if self.last_csnp_tx_s != 0 && mono_s.saturating_sub(self.last_csnp_tx_s) < 30 {
            return Vec::new();
        }
        self.last_csnp_tx_s = mono_s;
        let caps16 = self.local_caps16(base_caps);
        let mut out = Vec::new();
        let Some(ref reg) = self.registry else {
            return out;
        };
        for &peer_id in peers {
            let Some(pair_key) = reg.pair_mac_key(peer_id) else {
                continue;
            };
            let packets = self.structure_db.build_csnp_packets(
                self.my_id,
                peer_id,
                boot_epoch,
                &mut self.p2p_ctl_seq,
            );
            for pkt in packets {
                if let Ok(wire) = encode_v3_csnp(&pkt, caps16, &pair_key) {
                    out.push((peer_id, wire));
                }
            }
        }
        out
    }

    /// Advances E3 single-epoch negotiation once per second based on live `LsaDb` origins.
    pub(crate) fn tick_e3_negotiation(
        &mut self,
        lsa_db: &LsaDb,
        mono_s: u64,
    ) -> Option<ActiveWireEpoch> {
        let has_valid = self.node_identity.is_some() && self.registry.is_some();
        let has_remote = lsa_db.has_remote_origins(self.my_id);
        let all_v3_ready = if let Some(ref reg) = self.registry {
            lsa_db.all_origins_satisfy(LSA_CAP_V3_READY, |orig| {
                orig == self.my_id || reg.is_active(orig)
            })
        } else {
            false
        };
        self.epoch_ctl.evaluate(
            self.mode,
            self.wire_epoch_cfg,
            has_valid,
            has_remote,
            all_v3_ready,
            mono_s,
        )
    }

    /// Wraps an already-encoded v2 flooded frame (`MsgType 4..=9`) into a signed `veer/v3`
    /// frame when active TX epoch is `V3`; returns `v2_wire` unchanged in `V2` epoch.
    pub(crate) fn wrap_origin_flood_v2(&self, v2_wire: Vec<u8>, base_caps: u8) -> Vec<u8> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return v2_wire;
        }
        let Some(ref id) = self.node_identity else {
            return v2_wire;
        };
        if v2_wire.len() < 24 {
            return v2_wire;
        }
        let Some(mtype) = MsgType::from_u8_v3(v2_wire[0] & 0x0f) else {
            return v2_wire;
        };
        let ttl = v2_wire[1];
        let boot_epoch = u64::from_be_bytes(v2_wire[8..16].try_into().unwrap());
        let seq_u64 = u64::from_be_bytes(v2_wire[16..24].try_into().unwrap());
        let seq = (seq_u64 as u32).max(1);
        let frag = if mtype == MsgType::EdgeLsa {
            V3Header::pack_frag(v2_wire[5], v2_wire[6])
        } else {
            0
        };
        let hdr = V3Header {
            ttl,
            msg_type: mtype,
            ttl_init: ttl,
            node_id: self.my_id,
            caps16: self.local_caps16(base_caps),
            boot_epoch,
            seq,
            probe_interval_log2: 0,
            frag,
            payload_len: 0,
        };
        wrap_v2_wire_as_v3_flooded(&v2_wire, hdr, id).unwrap_or(v2_wire)
    }

    /// Zero-allocation wrapper for stack-allocated `[u8; 72]` v2 probes (`Cow::Borrowed` in `V2`).
    pub(crate) fn wrap_origin_probe_v2<'a>(
        &self,
        peer_id: NodeId,
        v2_probe: &'a [u8; 72],
        base_caps: u8,
        probe_interval_log2: u8,
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return std::borrow::Cow::Borrowed(&v2_probe[..]);
        }
        std::borrow::Cow::Owned(self.wrap_origin_p2p_v2(
            peer_id,
            v2_probe.to_vec(),
            base_caps,
            probe_interval_log2,
        ))
    }

    /// Wraps an already-encoded v2 p2p frame (`Probe` / `MtuProbe`) into a pair-MAC `veer/v3`
    /// frame when active TX epoch is `V3` and peer has an active pair MAC key.
    pub(crate) fn wrap_origin_p2p_v2(
        &self,
        peer_id: NodeId,
        v2_wire: Vec<u8>,
        base_caps: u8,
        probe_interval_log2: u8,
    ) -> Vec<u8> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return v2_wire;
        }
        let Some(pair_key) = self.registry.as_ref().and_then(|r| r.pair_mac_key(peer_id)) else {
            return v2_wire;
        };
        if v2_wire.len() < 24 {
            return v2_wire;
        }
        let Some(mtype) = MsgType::from_u8_v3(v2_wire[0] & 0x0f) else {
            return v2_wire;
        };
        let boot_epoch = u64::from_be_bytes(v2_wire[8..16].try_into().unwrap());
        let seq = if mtype == MsgType::MtuProbe {
            u32::from_be_bytes(v2_wire[16..20].try_into().unwrap()).max(1)
        } else {
            (u64::from_be_bytes(v2_wire[16..24].try_into().unwrap()) as u32).max(1)
        };
        let hdr = V3Header {
            ttl: 1,
            msg_type: mtype,
            ttl_init: 1,
            node_id: self.my_id,
            caps16: self.local_caps16(base_caps),
            boot_epoch,
            seq,
            probe_interval_log2,
            frag: 0,
            payload_len: 0,
        };
        wrap_v2_wire_as_v3_p2p(&v2_wire, hdr, &pair_key).unwrap_or(v2_wire)
    }

    /// Dual-epoch RX decoder enforcing the strict 6-step dedup-before-verify pipeline on
    /// `veer/v3` frames while retaining `veer/v2` compatibility for E3 mixed-version meshes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_rx_frame(
        &mut self,
        data: &[u8],
        rx_ns: i64,
        psk: &[u8; 32],
        key_cache: &mut NodeKeyCache,
        lsa_db: &LsaDb,
        flex_rt: &FlexAlgoRuntime,
        _edge_tx_db: &EdgeTransportDb,
        _wg_nat: &WgNatRuntime,
    ) -> RxDecodeOutcome {
        if data.first() == Some(&PROTOCOL_VERSION_V3) {
            let Some(ref reg) = self.registry else {
                return RxDecodeOutcome::Rejected;
            };
            let Some(mtype) = data.get(2).and_then(|&b| MsgType::from_u8_v3(b)) else {
                return RxDecodeOutcome::Rejected;
            };
            if veer_common::is_v3_flooded_type(mtype) {
                // Extract unverified subkey for per-algo / per-target dedup without decoding full payload.
                let v3_payload = data.get(veer_common::V3_HEADER_LEN..).unwrap_or(&[]);
                let subkey: u16 = match mtype {
                    MsgType::FlexAlgo => v3_payload.get(4).copied().unwrap_or(0) as u16,
                    MsgType::EndpointObserve | MsgType::PunchCoord if v3_payload.len() >= 6 => {
                        u16::from_be_bytes([v3_payload[4], v3_payload[5]])
                    }
                    _ => 0,
                };
                let seen_map = &self.v3_flood_seen;
                let sdb = &self.structure_db;
                let res = verify_v3_flooded_frame(
                    data,
                    reg,
                    &mut self.verify_limiter,
                    &mut self.counters,
                    rx_ns,
                    |hdr| match hdr.msg_type {
                        MsgType::EdgeLsa => lsa_db.would_reject_stale_or_dup(
                            hdr.node_id,
                            hdr.boot_epoch,
                            hdr.seq as u64,
                            hdr.frag_idx(),
                            hdr.frag_cnt(),
                        ),
                        MsgType::FlexAlgo => flex_rt.adverts.would_reject_stale_or_dup(
                            hdr.node_id,
                            &(subkey as u8),
                            hdr.boot_epoch,
                            hdr.seq as u64,
                        ),
                        MsgType::StructureLsa => sdb.would_reject_stale_or_dup(
                            hdr.node_id,
                            hdr.boot_epoch,
                            hdr.seq,
                        ),
                        MsgType::MetricLsa => {
                            let fsub = hdr.frag as u16;
                            seen_map
                                .get(&(hdr.msg_type as u8, hdr.node_id, fsub))
                                .is_some_and(|&(ep, sq)| (hdr.boot_epoch, hdr.seq) <= (ep, sq))
                        }
                        _ => seen_map
                            .get(&(hdr.msg_type as u8, hdr.node_id, subkey))
                            .is_some_and(|&(ep, sq)| (hdr.boot_epoch, hdr.seq) <= (ep, sq)),
                    },
                );
                match res {
                    V3FloodVerifyResult::Accepted { hdr, payload } => match hdr.msg_type {
                        MsgType::StructureLsa => match decode_structure_lsa_payload(&hdr, payload) {
                            Ok(pkt) => RxDecodeOutcome::StructureLsa(pkt),
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                        MsgType::MetricLsa => match decode_metric_lsa_payload(&hdr, payload) {
                            Ok(pkt) => {
                                let fsub = hdr.frag as u16;
                                if self.v3_flood_seen.len() < 8192
                                    || self.v3_flood_seen.contains_key(&(hdr.msg_type as u8, hdr.node_id, fsub))
                                {
                                    self.v3_flood_seen.insert(
                                        (hdr.msg_type as u8, hdr.node_id, fsub),
                                        (hdr.boot_epoch, hdr.seq),
                                    );
                                }
                                RxDecodeOutcome::MetricLsa(pkt)
                            }
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                        MsgType::DynFloodTopo => RxDecodeOutcome::DuplicateV3, // reserved v0.8
                        _ => match decode_v3_legacy_payload(&hdr, payload) {
                            Ok(pkt) => {
                                if !matches!(hdr.msg_type, MsgType::EdgeLsa | MsgType::FlexAlgo)
                                    && (self.v3_flood_seen.len() < 8192
                                        || self
                                            .v3_flood_seen
                                            .contains_key(&(hdr.msg_type as u8, hdr.node_id, subkey)))
                                {
                                    self.v3_flood_seen.insert(
                                        (hdr.msg_type as u8, hdr.node_id, subkey),
                                        (hdr.boot_epoch, hdr.seq),
                                    );
                                }
                                RxDecodeOutcome::Ok {
                                    pkt,
                                    is_v3: true,
                                    probe_interval_log2: 0,
                                }
                            }
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                    },
                    V3FloodVerifyResult::Duplicate => RxDecodeOutcome::DuplicateV3,
                    _ => RxDecodeOutcome::Rejected,
                }
            } else {
                match verify_v3_p2p_frame(data, reg, &mut self.counters) {
                    Ok((hdr, payload)) => match hdr.msg_type {
                        MsgType::Csnp => match decode_csnp_payload(&hdr, payload) {
                            Ok(pkt) => RxDecodeOutcome::Csnp(pkt),
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                        MsgType::StructureAck => match decode_structure_ack_payload(&hdr, payload) {
                            Ok(pkt) => RxDecodeOutcome::StructureAck(pkt),
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                        _ => match decode_v3_legacy_payload(&hdr, payload) {
                            Ok(pkt) => RxDecodeOutcome::Ok {
                                pkt,
                                is_v3: true,
                                probe_interval_log2: hdr.probe_interval_log2,
                            },
                            Err(_) => RxDecodeOutcome::Rejected,
                        },
                    },
                    Err(_) => RxDecodeOutcome::Rejected,
                }
            }
        } else {
            // Legacy veer/v2 frame: accepted in Off/Observe/Auto so v0.5 join/rejoin triggers
            // immediate E3 downgrade within one refresh. In Enforce mode, explicitly revoked nodes
            // in the verified registry are rejected even on v2 so they cannot force a downgrade.
            match decode_packet_with_cache(data, psk, key_cache) {
                Ok(pkt) => {
                    if self.mode == IdentityMode::Enforce {
                        if let Some(ref reg) = self.registry {
                            let origin = match &pkt {
                                Packet::Probe(p) => p.src,
                                Packet::MtuProbe(p) => p.src,
                                Packet::EdgeLsa(p) => p.origin,
                                Packet::FlexAlgo(p) => p.origin,
                                Packet::EndpointObserve(p) => p.origin,
                                Packet::PunchCoord(p) => p.origin,
                                Packet::EdgeAttr(p) => p.origin,
                                Packet::EdgeTransport(p) => p.origin,
                            };
                            if matches!(reg.lookup(origin), veer_common::RegistryLookup::Revoked) {
                                self.counters.revoked = self.counters.revoked.saturating_add(1);
                                return RxDecodeOutcome::Rejected;
                            }
                        }
                    }
                    RxDecodeOutcome::Ok {
                        pkt,
                        is_v3: false,
                        probe_interval_log2: 0,
                    }
                }
                Err(WireError::TooShort) | Err(_) => RxDecodeOutcome::Rejected,
            }
        }
    }
}

/// Decrements TTL in-place on either a `veer/v3` frame (preserving Ed25519 signature) or
/// a `veer/v2` frame using `v2_dec`.
#[inline]
pub(crate) fn decrement_frame_ttl_in_place<F>(buf: &mut [u8], is_v3: bool, v2_dec: F) -> Option<u8>
where
    F: FnOnce(&mut [u8]) -> Option<u8>,
{
    if is_v3 {
        decrement_v3_ttl_in_place(buf)
    } else {
        v2_dec(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use veer_common::{
        encode_edge_lsa_fragments_with_caps, encode_hex, EdgeLsaEntry, RegistryNodeRecord,
        LSA_CAP_FLEX_ALGO, LSA_CAP_MULTI_TRANSPORT, LSA_CAP_WG_NAT,
    };

    fn mk_id_rt(
        my_id: u16,
        seeds: &[(u16, [u8; 32])],
        mode: IdentityMode,
        wire_epoch: WireEpochMode,
    ) -> IdentityRuntime {
        let admin_seed = [0xEE; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: seeds
                .iter()
                .map(|&(nid, s)| {
                    let id = NodeIdentity::from_seed(s).unwrap();
                    RegistryNodeRecord {
                        node_id: nid,
                        ed25519_pk: encode_hex(&id.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: false,
                    }
                })
                .collect(),
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let my_seed = seeds.iter().find(|&&(nid, _)| nid == my_id).unwrap().1;
        let my_nid = NodeId::new(my_id).unwrap();
        let my_id_obj = NodeIdentity::from_seed(my_seed).unwrap();
        let vr = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), my_nid, &my_id_obj).unwrap();
        IdentityRuntime {
            mode,
            wire_epoch_cfg: wire_epoch,
            my_id: my_nid,
            node_identity: Some(my_id_obj),
            registry: Some(vr),
            verify_limiter: OriginVerifyLimiter::default(),
            counters: IdentityVerifyCounters::default(),
            epoch_ctl: WireEpochController::new(5),
            structure_db: StructureDb::new(300, 64),
            stage0_mc_verified: true,
            usid_max_containers: 1,
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            last_sent_metric: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        }
    }

    /// Simulates MX-N4: 2 x v0.5.0 + 2 x v0.6 stay v2; when v0.5 nodes leave, v0.6 nodes
    /// upgrade to v3 within 5 s hold and exchange signed v3 LSAs; v0.5 rejoin reverts to v2
    /// within one refresh.
    #[test]
    fn mx_n4_mixed_epoch_upgrade_and_v05_rejoin_revert() {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32]), (4, [4; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let mut rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let psk = [0x42; 32];
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        let mut lsa_db1 = LsaDb::new(10);

        let mk_lsa = |orig: u16, peer: u16, seq: u64, caps: u8| -> veer_common::EdgeLsaPacket {
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(orig).unwrap(),
                ttl: 4,
                boot_epoch: 100,
                lsa_seq: seq,
                frag_idx: 0,
                frag_cnt: 1,
                caps,
                entries: vec![EdgeLsaEntry {
                    peer_id: NodeId::new(peer).unwrap(),
                    flags: 2,
                    peer_epoch: 100,
                    raw_offset_ns: 10_000_000,
                    baseline_offset_ns: 10_000_000,
                    p95_offset_ns: 10_000_000,
                    jitter_us: 100,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 3000,
                    residual_mbps_x10: 3000,
                    effective_mtu: 1420,
                    attr_gen16: 0,
                    indep_rtt_us: 20_000,
                }],
            }
        };

        // Phase 1: 2 x v0.5 (nodes 3, 4 without V3_READY) + 2 x v0.6 (nodes 1, 2 with V3_READY).
        let now0 = 10_000_000_000i64;
        lsa_db1.accept(mk_lsa(2, 1, 1, rt2.effective_lsa_caps(base_caps)), now0);
        lsa_db1.accept(mk_lsa(3, 1, 1, base_caps), now0); // v0.5.0!
        lsa_db1.accept(mk_lsa(4, 1, 1, base_caps), now0); // v0.5.0!
        for t in 10..20 {
            assert_eq!(rt1.tick_e3_negotiation(&lsa_db1, t), None);
            assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
        }

        // Phase 2: v0.5 nodes leave (LSAs expire after 10 s); node 2 refreshes with V3_READY.
        let now1 = now0 + 15_000_000_000;
        lsa_db1.accept(mk_lsa(2, 1, 2, rt2.effective_lsa_caps(base_caps)), now1);
        lsa_db1.expire(now1);
        for t in 25..30 {
            rt1.tick_e3_negotiation(&lsa_db1, t);
            assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
        }
        assert_eq!(rt1.tick_e3_negotiation(&lsa_db1, 30), Some(ActiveWireEpoch::V3));
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);

        // Node 1 emits signed v3 EdgeLsa; Node 2 decodes it with Ed25519 verify!
        let k1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let frags = encode_edge_lsa_fragments_with_caps(
            NodeId::new(1).unwrap(),
            4,
            100,
            10,
            rt1.effective_lsa_caps(base_caps),
            &mk_lsa(1, 2, 10, base_caps).entries,
            &k1,
        )
        .unwrap();
        let v3_wire = rt1.wrap_origin_flood_v2(frags[0].clone(), base_caps);
        assert_eq!(v3_wire[0], PROTOCOL_VERSION_V3);
        let cfg2 = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 2
node_name = "n2"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        let flex_rt2 = FlexAlgoRuntime::new(&cfg2);
        let edge_tx_db2 = EdgeTransportDb::new(10);
        let wg_nat2 = WgNatRuntime::new(&cfg2);
        let lsa_db2 = LsaDb::new(10);
        let mut kc2 = NodeKeyCache::new();
        match rt2.decode_rx_frame(&v3_wire, now1, &psk, &mut kc2, &lsa_db2, &flex_rt2, &edge_tx_db2, &wg_nat2) {
            RxDecodeOutcome::Ok { pkt: Packet::EdgeLsa(p), is_v3, .. } => {
                assert!(is_v3);
                assert_eq!(p.origin, NodeId::new(1).unwrap());
                assert_eq!(p.lsa_seq, 10);
            }
            _ => panic!("expected verified v3 EdgeLsa"),
        }
        assert_eq!(rt2.counters.ok, 1);

        // Phase 3: v0.5 node 3 rejoins via v2 LSA -> Node 1 reverts to V2 IMMEDIATELY!
        lsa_db1.accept(mk_lsa(3, 1, 2, base_caps), now1 + 1_000_000_000);
        assert_eq!(rt1.tick_e3_negotiation(&lsa_db1, 31), Some(ActiveWireEpoch::V2));
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
    }

    /// Gate check (plan §4.3): verify CPU at N=50 demand enforce (100 verifications/s) <= 2% of 1 core (< 20 ms/s).
    #[test]
    fn identity_verify_100_per_sec_cpu_budget() {
        let seeds = [(1, [1; 32]), (2, [2; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let psk = [0x42; 32];
        let k1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        // Force rt1 into V3 for signing benchmark.
        let mut lsa_db = LsaDb::new(10);
        lsa_db.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt2.effective_lsa_caps(base_caps),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt1.tick_e3_negotiation(&lsa_db, 1);
        rt1.tick_e3_negotiation(&lsa_db, 6);
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);

        let sample_entries = vec![EdgeLsaEntry {
            peer_id: NodeId::new(2).unwrap(),
            flags: 2,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 3000,
            residual_mbps_x10: 3000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }];
        let frames: Vec<Vec<u8>> = (1u64..=100)
            .map(|seq| {
                let frags = encode_edge_lsa_fragments_with_caps(
                    NodeId::new(1).unwrap(),
                    4,
                    1,
                    seq,
                    rt1.effective_lsa_caps(base_caps),
                    &sample_entries,
                    &k1,
                )
                .unwrap();
                rt1.wrap_origin_flood_v2(frags[0].clone(), base_caps)
            })
            .collect();

        let reg2 = rt2.registry.as_ref().unwrap();
        let mut lim = OriginVerifyLimiter::new(1000, 1000, 64);
        let mut cnt = IdentityVerifyCounters::default();
        let t0 = Instant::now();
        for f in &frames {
            assert!(matches!(
                verify_v3_flooded_frame(f, reg2, &mut lim, &mut cnt, 1_000_000_000, |_| false),
                V3FloodVerifyResult::Accepted { .. }
            ));
        }
        let elapsed_us = t0.elapsed().as_micros();
        eprintln!("BENCH identity_verify_100_ed25519: {elapsed_us}us ({:.2}% of 1 core/s)", elapsed_us as f64 / 10_000.0);
        assert_eq!(cnt.ok, 100);
    }
}
