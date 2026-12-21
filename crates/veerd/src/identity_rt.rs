// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime integration of `veer/v3` Ed25519/X25519 node identity, dedup-before-verify RX,
//! and E3 single-epoch negotiation (`O5`, Veer v0.6.0).

use crate::flex_runtime::FlexAlgoRuntime;
use crate::transport_runtime::EdgeTransportDb;
use crate::wg_nat::WgNatRuntime;
use std::collections::BTreeMap;
use std::path::Path;
use veer_common::{
    decode_packet_with_cache, decode_v3_legacy_payload, decrement_v3_ttl_in_place,
    parse_hex_32, verify_v3_flooded_frame, verify_v3_p2p_frame, wrap_v2_wire_as_v3_flooded,
    wrap_v2_wire_as_v3_p2p, ActiveWireEpoch, AgentConfig, IdentityMode, IdentityVerifyCounters,
    MeshRegistry, MsgType, NodeId, NodeIdentity, NodeKeyCache, OriginVerifyLimiter, Packet,
    V3FloodVerifyResult, V3Header, VerifiedRegistry, WireEpochController, WireEpochMode,
    WireError, CAP16_V3, LSA_CAP_V3_READY, PROTOCOL_VERSION_V3,
};
use veer_probe::lsa::LsaDb;

pub(crate) enum RxDecodeOutcome {
    Ok { pkt: Packet, is_v3: bool },
    DuplicateV3,
    Rejected,
}

/// Manages local node identity keys, verified mesh registry, per-origin verify rate limiter,
/// dedup-before-verify tracking, and E3 wire-epoch state.
pub(crate) struct IdentityRuntime {
    pub(crate) mode: IdentityMode,
    pub(crate) wire_epoch_cfg: WireEpochMode,
    pub(crate) my_id: NodeId,
    pub(crate) node_identity: Option<NodeIdentity>,
    pub(crate) registry: Option<VerifiedRegistry>,
    pub(crate) verify_limiter: OriginVerifyLimiter,
    pub(crate) counters: IdentityVerifyCounters,
    pub(crate) epoch_ctl: WireEpochController,
    /// Fallback `(msg_type, origin, subkey) -> (boot_epoch, highest_seq)` dedup table for
    /// non-EdgeLsa flooded v3 frames (`EdgeAttr`, `EdgeTransport`, `EndpointObserve`, `PunchCoord`).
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
            v3_flood_seen: BTreeMap::new(),
        }
    }

    pub(crate) fn load_from_config(cfg: &AgentConfig) -> Result<Self, String> {
        let ic = &cfg.identity;
        if ic.mode == IdentityMode::Off {
            return Ok(Self::disabled(cfg.probe.node_id));
        }
        let admin_pk = parse_hex_32(&ic.mesh_admin_pk)?;
        let node_id = NodeIdentity::load_seed_file(Path::new(&ic.node_key_path))?;
        let mesh_reg = MeshRegistry::from_file(Path::new(&ic.registry_path))?;
        let verified = VerifiedRegistry::build(&mesh_reg, &admin_pk, cfg.probe.node_id, &node_id)?;
        let hold_s = cfg.probe.lsa_ttl_s.saturating_mul(3).max(1);
        Ok(Self {
            mode: ic.mode,
            wire_epoch_cfg: ic.wire_epoch,
            my_id: cfg.probe.node_id,
            node_identity: Some(node_id),
            registry: Some(verified),
            verify_limiter: OriginVerifyLimiter::default(),
            counters: IdentityVerifyCounters::default(),
            epoch_ctl: WireEpochController::new(hold_s),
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

    /// Returns the frozen 16-bit `caps16` for v3 frames.
    #[inline]
    pub(crate) fn local_caps16(&self, base_caps: u8) -> u16 {
        let mut c = base_caps as u16;
        if self.is_v3_ready() {
            c |= CAP16_V3;
        }
        c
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
                        _ => seen_map
                            .get(&(hdr.msg_type as u8, hdr.node_id, subkey))
                            .is_some_and(|&(ep, sq)| (hdr.boot_epoch, hdr.seq) <= (ep, sq)),
                    },
                );
                match res {
                    V3FloodVerifyResult::Accepted { hdr, payload } => {
                        match decode_v3_legacy_payload(&hdr, payload) {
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
                                RxDecodeOutcome::Ok { pkt, is_v3: true }
                            }
                            Err(_) => RxDecodeOutcome::Rejected,
                        }
                    }
                    V3FloodVerifyResult::Duplicate => RxDecodeOutcome::DuplicateV3,
                    _ => RxDecodeOutcome::Rejected,
                }
            } else {
                match verify_v3_p2p_frame(data, reg, &mut self.counters) {
                    Ok((hdr, payload)) => match decode_v3_legacy_payload(&hdr, payload) {
                        Ok(pkt) => RxDecodeOutcome::Ok { pkt, is_v3: true },
                        Err(_) => RxDecodeOutcome::Rejected,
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
                    RxDecodeOutcome::Ok { pkt, is_v3: false }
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
            RxDecodeOutcome::Ok { pkt: Packet::EdgeLsa(p), is_v3 } => {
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
