// SPDX-License-Identifier: MIT OR Apache-2.0
//! `veer/v3` Regime A wire payloads (`MsgType 10..=14`), drift extrapolation, reliable
//! StructureLSA flooding (`StructureAck` + periodic `Csnp`), and Stage 0 kernel gate (`A2, A3, A6, A7`).

use crate::identity::NodeIdentity;
use crate::types::{NodeId, TransportId};
use crate::wire::{MsgType, WireError};
use crate::wire_v3::{encode_v3_flooded_frame, encode_v3_p2p_frame, V3Header};
use std::collections::BTreeMap;

pub const MAX_STRUCTURE_ADJS: usize = 64;
pub const MAX_METRIC_ADJS: usize = 16;
pub const METRIC_ADJ_ENTRY_LEN: usize = 59;
pub const MAX_CSNP_ENTRIES: usize = 64;
pub const CSNP_ENTRY_LEN: usize = 14;
pub const STRUCTURE_ACK_PAYLOAD_LEN: usize = 16;
pub const MAX_DYN_FLOOD_EDGES: usize = 128;

/// Computes the deterministic per-adjacency uA function slot (`0xE000 | (peer & 0x0FFF)`, A7).
#[inline]
pub const fn default_ua_sid(peer_id: NodeId) -> u16 {
    crate::sid_space::UA_MIN | (peer_id.get() & 0x0FFF)
}

/// Returns `true` iff Joint Stage 0 cases `S0-6` (2-container `encap.red` + `End` shift) and
/// `S0-9` (`seg6_lwt_headroom` = 64/80/96 B) have archived PASS evidence for the running kernel
/// major.minor (`bench/stage0/results/v0.6.0/`: Linux `6.12` LTS and `7.0`).
pub fn stage0_multi_container_verified_for_kernel(kernel_release: &str) -> bool {
    let mut parts = kernel_release.trim().split('.');
    let major: u32 = match parts.next().and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => return false,
    };
    let minor_raw = parts.next().unwrap_or("");
    let minor_digits: String = minor_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    let minor: u32 = match minor_digits.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    matches!((major, minor), (6, 12) | (7, 0))
}

/// Returns the local Linux kernel release string (from `/proc/sys/kernel/osrelease`) or empty on non-Linux.
pub fn running_kernel_release() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// Per-transport descriptor embedded inside a `StructureAdjEntry` (4 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureTransportEntry {
    pub tx_id: TransportId,
    pub flags: u8,
    pub effective_mtu: u16,
}

/// Per-adjacency structural state advertised in `StructureLsa` (`MsgType 10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureAdjEntry {
    pub peer_id: NodeId,
    pub ua_sid: u16,
    pub flags: u8,
    pub effective_mtu: u16,
    pub capacity_mbps_x10: u32,
    pub transports: Vec<StructureTransportEntry>,
}

/// `MsgType 10` (`StructureLsa`): slow-changing topology, uA slots, transports, caps16, `attr_gen16`,
/// and verified MTU. Flooded with Ed25519 signature and acked per hop (`StructureAck` + `Csnp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureLsaPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub caps16: u16,
    pub attr_gen16: u16,
    pub entries: Vec<StructureAdjEntry>,
}

/// Per-adjacency live telemetry entry in `MetricLsa` (`MsgType 11`, 59 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricAdjEntry {
    pub peer_id: NodeId,
    pub flags: u8,
    pub peer_epoch: u64,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    /// Linear drift slope of `baseline_offset_ns` in ns/s (clamped to `i32` ~ +/-2.14 s/s).
    pub baseline_slope_ns_per_s: i32,
    pub p95_offset_ns: i64,
    pub jitter_us: u32,
    pub loss_long_ppm: u32,
    pub loss_short_ppm: u32,
    pub residual_mbps_x10: u32,
    pub indep_rtt_us: u32,
}

impl MetricAdjEntry {
    /// Extrapolates `baseline_offset_ns + baseline_slope_ns_per_s * dt_s` with clamping (`A2`).
    #[inline]
    pub fn extrapolated_baseline_ns(&self, dt_s: i64) -> i64 {
        let clamped_dt = dt_s.clamp(0, 600) as i128;
        let pred = (self.baseline_offset_ns as i128)
            + (self.baseline_slope_ns_per_s as i128) * clamped_dt;
        pred.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Returns `true` if `actual_baseline_ns` diverges from the linear prediction by at least the
    /// v0.5 significance threshold (`max(5 ms, 10% of |baseline|)`).
    #[inline]
    pub fn exceeds_metric_significance(&self, actual_baseline_ns: i64, dt_s: i64) -> bool {
        let pred = self.extrapolated_baseline_ns(dt_s);
        let diff = (actual_baseline_ns as i128 - pred as i128).abs();
        let abs_thr: i128 = 5_000_000; // 5 ms
        let rel_thr: i128 = (self.baseline_offset_ns as i128).abs() / 10;
        diff >= abs_thr.max(rel_thr)
    }
}

/// `MsgType 11` (`MetricLsa`): unacked soft-state delay/jitter/loss/drift telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricLsaPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub caps16: u16,
    pub frag_idx: u8,
    pub frag_cnt: u8,
    pub entries: Vec<MetricAdjEntry>,
}

/// Single origin version digest carried in `Csnp` (`MsgType 12`, 14 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsnpEntry {
    pub origin: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
}

/// `MsgType 12` (`Csnp`): per-adjacency periodic summary of live `StructureLsa` versions (p2p).
/// Carries an explicit inclusive `[range_start, range_end]` origin range so multi-chunk CSNPs
/// at `N > 64` never trigger cross-chunk repair storms (`P0-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsnpPacket {
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
    pub range_start: u16,
    pub range_end: u16,
    pub entries: Vec<CsnpEntry>,
}

/// `MsgType 13` (`StructureAck`): per-hop explicit acknowledgement for a `StructureLsa` (p2p).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureAckPacket {
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
    pub acked_origin: NodeId,
    pub acked_boot_epoch: u64,
    pub acked_seq: u32,
}

/// `MsgType 14` (`DynFloodTopo`): RFC 9667 dynamic flooding topology placeholder (format-defined
/// only in `v0.6.0`; behavior deferred to `v0.8.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynFloodTopoPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub area_leader: NodeId,
    pub topo_gen: u32,
    pub enabled_edges: Vec<(NodeId, NodeId)>,
}

// ---- Wire Encoders & Decoders ----

pub fn encode_structure_lsa_payload(pkt: &StructureLsaPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_STRUCTURE_ADJS {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    let mut out = Vec::with_capacity(4 + pkt.entries.len() * 16);
    out.extend_from_slice(&pkt.attr_gen16.to_be_bytes());
    out.push(pkt.entries.len() as u8);
    out.push(0); // reserved
    for e in &pkt.entries {
        if e.transports.len() > 4 {
            return Err(WireError::TooManyEntries(e.transports.len()));
        }
        out.extend_from_slice(&e.peer_id.get().to_be_bytes());
        out.extend_from_slice(&e.ua_sid.to_be_bytes());
        out.push(e.flags);
        out.push(e.transports.len() as u8);
        out.extend_from_slice(&e.effective_mtu.to_be_bytes());
        out.extend_from_slice(&e.capacity_mbps_x10.to_be_bytes());
        for t in &e.transports {
            out.push(t.tx_id.get());
            out.push(t.flags);
            out.extend_from_slice(&t.effective_mtu.to_be_bytes());
        }
    }
    Ok(out)
}

pub fn decode_structure_lsa_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<StructureLsaPacket, WireError> {
    if hdr.msg_type != MsgType::StructureLsa || payload.len() < 4 {
        return Err(WireError::BadLength);
    }
    let attr_gen16 = u16::from_be_bytes([payload[0], payload[1]]);
    let count = payload[2] as usize;
    if count > MAX_STRUCTURE_ADJS {
        return Err(WireError::TooManyEntries(count));
    }
    let mut off = 4usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 12 > payload.len() {
            return Err(WireError::BadLength);
        }
        let peer_id = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let ua_sid = u16::from_be_bytes([payload[off + 2], payload[off + 3]]);
        let flags = payload[off + 4];
        let n_tx = payload[off + 5] as usize;
        if n_tx > 4 {
            return Err(WireError::TooManyEntries(n_tx));
        }
        let effective_mtu = u16::from_be_bytes([payload[off + 6], payload[off + 7]]);
        let capacity_mbps_x10 = u32::from_be_bytes(payload[off + 8..off + 12].try_into().unwrap());
        off += 12;
        if off + n_tx * 4 > payload.len() {
            return Err(WireError::BadLength);
        }
        let mut transports = Vec::with_capacity(n_tx);
        for _ in 0..n_tx {
            let tx_id = TransportId::new(payload[off]).map_err(|_| WireError::BadLength)?;
            let tflags = payload[off + 1];
            let tmtu = u16::from_be_bytes([payload[off + 2], payload[off + 3]]);
            off += 4;
            transports.push(StructureTransportEntry {
                tx_id,
                flags: tflags,
                effective_mtu: tmtu,
            });
        }
        entries.push(StructureAdjEntry {
            peer_id,
            ua_sid,
            flags,
            effective_mtu,
            capacity_mbps_x10,
            transports,
        });
    }
    if off != payload.len() {
        return Err(WireError::BadLength);
    }
    Ok(StructureLsaPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        caps16: hdr.caps16,
        attr_gen16,
        entries,
    })
}

pub fn encode_v3_structure_lsa(
    pkt: &StructureLsaPacket,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_structure_lsa_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::StructureLsa,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16: pkt.caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

pub fn encode_metric_lsa_payload(pkt: &MetricLsaPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_METRIC_ADJS {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    let mut out = Vec::with_capacity(2 + pkt.entries.len() * METRIC_ADJ_ENTRY_LEN);
    out.push(pkt.entries.len() as u8);
    out.push(0); // reserved
    for e in &pkt.entries {
        out.extend_from_slice(&e.peer_id.get().to_be_bytes());
        out.push(e.flags);
        out.extend_from_slice(&e.peer_epoch.to_be_bytes());
        out.extend_from_slice(&e.raw_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.baseline_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.baseline_slope_ns_per_s.to_be_bytes());
        out.extend_from_slice(&e.p95_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.jitter_us.to_be_bytes());
        out.extend_from_slice(&e.loss_long_ppm.to_be_bytes());
        out.extend_from_slice(&e.loss_short_ppm.to_be_bytes());
        out.extend_from_slice(&e.residual_mbps_x10.to_be_bytes());
        out.extend_from_slice(&e.indep_rtt_us.to_be_bytes());
    }
    Ok(out)
}

pub fn decode_metric_lsa_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<MetricLsaPacket, WireError> {
    if hdr.msg_type != MsgType::MetricLsa || payload.len() < 2 {
        return Err(WireError::BadLength);
    }
    let count = payload[0] as usize;
    if count > MAX_METRIC_ADJS || payload.len() != 2 + count * METRIC_ADJ_ENTRY_LEN {
        return Err(WireError::BadLength);
    }
    let mut off = 2usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let peer_id = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let flags = payload[off + 2];
        let peer_epoch = u64::from_be_bytes(payload[off + 3..off + 11].try_into().unwrap());
        let raw_offset_ns = i64::from_be_bytes(payload[off + 11..off + 19].try_into().unwrap());
        let baseline_offset_ns = i64::from_be_bytes(payload[off + 19..off + 27].try_into().unwrap());
        let baseline_slope_ns_per_s =
            i32::from_be_bytes(payload[off + 27..off + 31].try_into().unwrap());
        let p95_offset_ns = i64::from_be_bytes(payload[off + 31..off + 39].try_into().unwrap());
        let jitter_us = u32::from_be_bytes(payload[off + 39..off + 43].try_into().unwrap());
        let loss_long_ppm = u32::from_be_bytes(payload[off + 43..off + 47].try_into().unwrap());
        let loss_short_ppm = u32::from_be_bytes(payload[off + 47..off + 51].try_into().unwrap());
        let residual_mbps_x10 = u32::from_be_bytes(payload[off + 51..off + 55].try_into().unwrap());
        let indep_rtt_us = u32::from_be_bytes(payload[off + 55..off + 59].try_into().unwrap());
        off += METRIC_ADJ_ENTRY_LEN;
        entries.push(MetricAdjEntry {
            peer_id,
            flags,
            peer_epoch,
            raw_offset_ns,
            baseline_offset_ns,
            baseline_slope_ns_per_s,
            p95_offset_ns,
            jitter_us,
            loss_long_ppm,
            loss_short_ppm,
            residual_mbps_x10,
            indep_rtt_us,
        });
    }
    Ok(MetricLsaPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        caps16: hdr.caps16,
        frag_idx: hdr.frag_idx(),
        frag_cnt: hdr.frag_cnt(),
        entries,
    })
}

pub fn encode_v3_metric_lsa(
    pkt: &MetricLsaPacket,
    caps16: u16,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_metric_lsa_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::MetricLsa,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: V3Header::pack_frag(pkt.frag_idx, pkt.frag_cnt),
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

pub fn encode_csnp_payload(pkt: &CsnpPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_CSNP_ENTRIES || pkt.range_start == 0 || pkt.range_start > pkt.range_end {
        return Err(WireError::BadLength);
    }
    let mut out = Vec::with_capacity(8 + pkt.entries.len() * CSNP_ENTRY_LEN);
    out.extend_from_slice(&pkt.dst.get().to_be_bytes());
    out.push(pkt.entries.len() as u8);
    out.push(0); // flags (reserved)
    out.extend_from_slice(&pkt.range_start.to_be_bytes());
    out.extend_from_slice(&pkt.range_end.to_be_bytes());
    for e in &pkt.entries {
        out.extend_from_slice(&e.origin.get().to_be_bytes());
        out.extend_from_slice(&e.boot_epoch.to_be_bytes());
        out.extend_from_slice(&e.seq.to_be_bytes());
    }
    Ok(out)
}

pub fn decode_csnp_payload(hdr: &V3Header, payload: &[u8]) -> Result<CsnpPacket, WireError> {
    if hdr.msg_type != MsgType::Csnp || payload.len() < 8 {
        return Err(WireError::BadLength);
    }
    let dst = NodeId::new(u16::from_be_bytes([payload[0], payload[1]]))
        .map_err(WireError::BadNodeId)?;
    let count = payload[2] as usize;
    let range_start = u16::from_be_bytes([payload[4], payload[5]]);
    let range_end = u16::from_be_bytes([payload[6], payload[7]]);
    if count > MAX_CSNP_ENTRIES
        || range_start == 0
        || range_start > range_end
        || payload.len() != 8 + count * CSNP_ENTRY_LEN
    {
        return Err(WireError::BadLength);
    }
    let mut off = 8usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let origin = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let boot_epoch = u64::from_be_bytes(payload[off + 2..off + 10].try_into().unwrap());
        let seq = u32::from_be_bytes(payload[off + 10..off + 14].try_into().unwrap());
        off += CSNP_ENTRY_LEN;
        entries.push(CsnpEntry {
            origin,
            boot_epoch,
            seq,
        });
    }
    Ok(CsnpPacket {
        src: hdr.node_id,
        dst,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        range_start,
        range_end,
        entries,
    })
}

pub fn encode_v3_csnp(
    pkt: &CsnpPacket,
    caps16: u16,
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let payload = encode_csnp_payload(pkt)?;
    let hdr = V3Header {
        ttl: 1,
        msg_type: MsgType::Csnp,
        ttl_init: 1,
        node_id: pkt.src,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_p2p_frame(hdr, &payload, pair_mac_key)
}

pub fn encode_structure_ack_payload(pkt: &StructureAckPacket) -> [u8; STRUCTURE_ACK_PAYLOAD_LEN] {
    let mut out = [0u8; STRUCTURE_ACK_PAYLOAD_LEN];
    out[0..2].copy_from_slice(&pkt.dst.get().to_be_bytes());
    out[2..4].copy_from_slice(&pkt.acked_origin.get().to_be_bytes());
    out[4..12].copy_from_slice(&pkt.acked_boot_epoch.to_be_bytes());
    out[12..16].copy_from_slice(&pkt.acked_seq.to_be_bytes());
    out
}

pub fn decode_structure_ack_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<StructureAckPacket, WireError> {
    if hdr.msg_type != MsgType::StructureAck || payload.len() != STRUCTURE_ACK_PAYLOAD_LEN {
        return Err(WireError::BadLength);
    }
    let dst = NodeId::new(u16::from_be_bytes([payload[0], payload[1]]))
        .map_err(WireError::BadNodeId)?;
    let acked_origin = NodeId::new(u16::from_be_bytes([payload[2], payload[3]]))
        .map_err(WireError::BadNodeId)?;
    let acked_boot_epoch = u64::from_be_bytes(payload[4..12].try_into().unwrap());
    let acked_seq = u32::from_be_bytes(payload[12..16].try_into().unwrap());
    Ok(StructureAckPacket {
        src: hdr.node_id,
        dst,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        acked_origin,
        acked_boot_epoch,
        acked_seq,
    })
}

pub fn encode_v3_structure_ack(
    pkt: &StructureAckPacket,
    caps16: u16,
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let payload = encode_structure_ack_payload(pkt);
    let hdr = V3Header {
        ttl: 1,
        msg_type: MsgType::StructureAck,
        ttl_init: 1,
        node_id: pkt.src,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_p2p_frame(hdr, &payload, pair_mac_key)
}

pub fn encode_dyn_flood_topo_payload(pkt: &DynFloodTopoPacket) -> Result<Vec<u8>, WireError> {
    if pkt.enabled_edges.len() > MAX_DYN_FLOOD_EDGES {
        return Err(WireError::TooManyEntries(pkt.enabled_edges.len()));
    }
    let mut out = Vec::with_capacity(8 + pkt.enabled_edges.len() * 4);
    out.extend_from_slice(&pkt.area_leader.get().to_be_bytes());
    out.extend_from_slice(&pkt.topo_gen.to_be_bytes());
    out.extend_from_slice(&(pkt.enabled_edges.len() as u16).to_be_bytes());
    for &(u, v) in &pkt.enabled_edges {
        out.extend_from_slice(&u.get().to_be_bytes());
        out.extend_from_slice(&v.get().to_be_bytes());
    }
    Ok(out)
}

pub fn decode_dyn_flood_topo_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<DynFloodTopoPacket, WireError> {
    if hdr.msg_type != MsgType::DynFloodTopo || payload.len() < 8 {
        return Err(WireError::BadLength);
    }
    let area_leader = NodeId::new(u16::from_be_bytes([payload[0], payload[1]]))
        .map_err(WireError::BadNodeId)?;
    let topo_gen = u32::from_be_bytes(payload[2..6].try_into().unwrap());
    let count = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if count > MAX_DYN_FLOOD_EDGES || payload.len() != 8 + count * 4 {
        return Err(WireError::BadLength);
    }
    let mut off = 8usize;
    let mut enabled_edges = Vec::with_capacity(count);
    for _ in 0..count {
        let u = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let v = NodeId::new(u16::from_be_bytes([payload[off + 2], payload[off + 3]]))
            .map_err(WireError::BadNodeId)?;
        off += 4;
        enabled_edges.push((u, v));
    }
    Ok(DynFloodTopoPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        area_leader,
        topo_gen,
        enabled_edges,
    })
}

pub fn encode_v3_dyn_flood_topo(
    pkt: &DynFloodTopoPacket,
    caps16: u16,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_dyn_flood_topo_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::DynFloodTopo,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

// ---- Reliable StructureLSA DB + CSNP + Per-Hop Ack State Machine (A3) ----

/// Stored verified `StructureLsa` together with its original signed wire bytes (so CSNP repair
/// and per-hop retransmit replay the origin's authentic Ed25519 signature without re-signing).
#[derive(Debug, Clone)]
pub struct StoredStructureLsa {
    pub packet: StructureLsaPacket,
    pub signed_wire: Vec<u8>,
    pub received_raw_ns: i64,
}

#[derive(Debug, Clone)]
struct PendingAck {
    boot_epoch: u64,
    seq: u32,
    next_retry_raw_ns: i64,
    retries: u8,
    wire: std::sync::Arc<[u8]>,
}

/// Reliable `StructureLsa` database with per-hop `StructureAck` retransmission (`2*RTT + 50 ms`)
/// and periodic `Csnp` summary reconciliation (`A3`).
#[derive(Debug)]
pub struct StructureDb {
    entries: BTreeMap<NodeId, StoredStructureLsa>,
    highest_seen: BTreeMap<NodeId, (u64, u32)>,
    pending_acks: BTreeMap<(NodeId, NodeId), PendingAck>,
    max_origins: usize,
    ttl_ns: i64,
}

impl StructureDb {
    pub fn new(ttl_s: u64, max_origins: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            highest_seen: BTreeMap::new(),
            pending_acks: BTreeMap::new(),
            max_origins: max_origins.max(2),
            ttl_ns: (ttl_s.max(30) as i64).saturating_mul(1_000_000_000),
        }
    }

    pub fn would_reject_stale_or_dup(&self, origin: NodeId, boot_epoch: u64, seq: u32) -> bool {
        self.highest_seen
            .get(&origin)
            .is_some_and(|&(ep, sq)| (boot_epoch, seq) <= (ep, sq))
    }

    /// Accepts a verified `StructureLsa` (or updates local origin's entry), returning `true` iff
    /// strictly newer than `highest_seen`.
    pub fn accept(
        &mut self,
        packet: StructureLsaPacket,
        signed_wire: Vec<u8>,
        now_raw_ns: i64,
    ) -> bool {
        let origin = packet.origin;
        let ver = (packet.boot_epoch, packet.seq);
        if self.highest_seen.get(&origin).is_some_and(|&prev| ver <= prev) {
            return false;
        }
        if !self.entries.contains_key(&origin) && self.entries.len() >= self.max_origins {
            return false;
        }
        self.highest_seen.insert(origin, ver);
        self.entries.insert(
            origin,
            StoredStructureLsa {
                packet,
                signed_wire,
                received_raw_ns: now_raw_ns,
            },
        );
        true
    }

    pub fn get(&self, origin: NodeId) -> Option<&StoredStructureLsa> {
        self.entries.get(&origin)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` iff every node in `nodes` (other than `me`, which is checked locally)
    /// advertises all bits in `cap_mask` via its live `StructureLsa`.
    pub fn all_nodes_advertise_caps16(
        &self,
        nodes: &[NodeId],
        me: NodeId,
        local_caps16: u16,
        cap_mask: u16,
    ) -> bool {
        if (local_caps16 & cap_mask) != cap_mask {
            return false;
        }
        for &n in nodes {
            if n == me {
                continue;
            }
            let Some(st) = self.entries.get(&n) else {
                return false;
            };
            if (st.packet.caps16 & cap_mask) != cap_mask {
                return false;
            }
        }
        true
    }

    /// Records a transmitted `StructureLsa` awaiting per-hop `StructureAck` from `peer_id`.
    /// Retransmit deadline is `now + 2 * rtt_ms + 50 ms` (`A3`).
    #[allow(clippy::too_many_arguments)]
    pub fn track_pending_ack(
        &mut self,
        peer_id: NodeId,
        origin: NodeId,
        boot_epoch: u64,
        seq: u32,
        wire: std::sync::Arc<[u8]>,
        rtt_ms: f64,
        now_raw_ns: i64,
    ) {
        let global_cap = self.max_origins.saturating_mul(64).max(4096);
        if self.pending_acks.len() >= global_cap
            && !self.pending_acks.contains_key(&(peer_id, origin))
        {
            return;
        }
        let lo = NodeId::new(crate::types::MIN_NODE_ID).unwrap();
        let hi = NodeId::new(crate::types::MAX_NODE_ID).unwrap();
        let peer_count = self.pending_acks.range((peer_id, lo)..=(peer_id, hi)).count();
        if peer_count >= self.max_origins && !self.pending_acks.contains_key(&(peer_id, origin)) {
            return;
        }
        let rto_ms = (2.0 * rtt_ms.clamp(1.0, 2000.0) + 50.0) as i64;
        self.pending_acks.insert(
            (peer_id, origin),
            PendingAck {
                boot_epoch,
                seq,
                next_retry_raw_ns: now_raw_ns.saturating_add(rto_ms.saturating_mul(1_000_000)),
                retries: 0,
                wire,
            },
        );
    }

    /// Clears pending ack state when a matching or newer `StructureAck` arrives from `peer_id`.
    pub fn on_ack(&mut self, ack: &StructureAckPacket) -> bool {
        if let Some(pa) = self.pending_acks.get(&(ack.src, ack.acked_origin)) {
            if (ack.acked_boot_epoch, ack.acked_seq) >= (pa.boot_epoch, pa.seq) {
                self.pending_acks.remove(&(ack.src, ack.acked_origin));
                return true;
            }
        }
        false
    }

    /// Collects due retransmissions (`now_raw_ns >= next_retry_raw_ns`), capping retries at 5.
    pub fn poll_retransmits(
        &mut self,
        now_raw_ns: i64,
        rtt_ms_for: impl Fn(NodeId) -> f64,
    ) -> Vec<(NodeId, std::sync::Arc<[u8]>)> {
        let mut out = Vec::new();
        let mut drop_keys = Vec::new();
        for (&(peer_id, origin), pa) in &mut self.pending_acks {
            if now_raw_ns >= pa.next_retry_raw_ns {
                if pa.retries >= 5 {
                    drop_keys.push((peer_id, origin));
                    continue;
                }
                pa.retries += 1;
                let rto_ms = (2.0 * rtt_ms_for(peer_id).clamp(1.0, 2000.0) + 50.0) as i64;
                let backoff_ms = rto_ms.saturating_mul(1i64 << (pa.retries.min(4) - 1));
                pa.next_retry_raw_ns = now_raw_ns.saturating_add(backoff_ms.saturating_mul(1_000_000));
                out.push((peer_id, std::sync::Arc::clone(&pa.wire)));
            }
        }
        for k in drop_keys {
            self.pending_acks.remove(&k);
        }
        out
    }

    /// Builds ranged `CsnpPacket` chunks summarizing all live `StructureLsa` versions for `dst`.
    /// Each chunk covers an explicit disjoint inclusive origin range `[range_start, range_end]`
    /// partitioning `1..=0xFFFF` so `N > 64` never causes cross-chunk repair storms (`P0-2`).
    pub fn build_csnp_packets(
        &self,
        src: NodeId,
        dst: NodeId,
        boot_epoch: u64,
        seq_counter: &mut u32,
    ) -> Vec<CsnpPacket> {
        let all: Vec<CsnpEntry> = self
            .entries
            .values()
            .map(|st| CsnpEntry {
                origin: st.packet.origin,
                boot_epoch: st.packet.boot_epoch,
                seq: st.packet.seq,
            })
            .collect();
        if all.is_empty() {
            *seq_counter = seq_counter.wrapping_add(1).max(1);
            return vec![CsnpPacket {
                src,
                dst,
                boot_epoch,
                seq: *seq_counter,
                range_start: 1,
                range_end: u16::MAX,
                entries: Vec::new(),
            }];
        }
        let chunks: Vec<&[CsnpEntry]> = all.chunks(MAX_CSNP_ENTRIES).collect();
        let n_chunks = chunks.len();
        let mut out = Vec::with_capacity(n_chunks);
        for (i, chunk) in chunks.iter().enumerate() {
            *seq_counter = seq_counter.wrapping_add(1).max(1);
            let range_start = if i == 0 {
                1u16
            } else {
                chunk[0].origin.get()
            };
            let range_end = if i + 1 == n_chunks {
                u16::MAX
            } else {
                chunks[i + 1][0].origin.get().saturating_sub(1).max(range_start)
            };
            out.push(CsnpPacket {
                src,
                dst,
                boot_epoch,
                seq: *seq_counter,
                range_start,
                range_end,
                entries: chunk.to_vec(),
            });
        }
        out
    }

    /// Compares a peer's ranged `CsnpPacket` against our live `StructureDb`, repairing ONLY
    /// origins inside `[peer_csnp.range_start, peer_csnp.range_end]` where we hold a newer version.
    pub fn diff_csnp_missing_for_peer(&self, peer_csnp: &CsnpPacket) -> Vec<Vec<u8>> {
        let mut peer_versions: BTreeMap<NodeId, (u64, u32)> = BTreeMap::new();
        for e in &peer_csnp.entries {
            peer_versions.insert(e.origin, (e.boot_epoch, e.seq));
        }
        let mut repair_wires = Vec::new();
        for (&origin, st) in &self.entries {
            let oid = origin.get();
            if oid < peer_csnp.range_start || oid > peer_csnp.range_end {
                continue;
            }
            let my_ver = (st.packet.boot_epoch, st.packet.seq);
            let peer_has = peer_versions.get(&origin).copied();
            if peer_has.is_none_or(|pv| pv < my_ver) {
                repair_wires.push(st.signed_wire.clone());
            }
        }
        repair_wires
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        self.entries
            .retain(|_, st| now_raw_ns.saturating_sub(st.received_raw_ns) <= self.ttl_ns);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{encode_hex, IdentityVerifyCounters, MeshRegistry, OriginVerifyLimiter, RegistryNodeRecord, VerifiedRegistry};
    use crate::wire_v3::{
        verify_v3_flooded_frame, verify_v3_p2p_frame, V3FloodVerifyResult, CAP16_FAD_SEMANTICS_2,
        CAP16_MULTI_CONTAINER, CAP16_UA_ADVERT, CAP16_V3,
    };

    fn mk_pair() -> (NodeIdentity, NodeIdentity, VerifiedRegistry, VerifiedRegistry) {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(1).unwrap(), &id1).unwrap();
        let vr2 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(2).unwrap(), &id2).unwrap();
        (id1, id2, vr1, vr2)
    }

    #[test]
    fn v3_structure_metric_csnp_ack_dynflood_kats() {
        let (id1, _id2, _vr1, vr2) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let caps = CAP16_V3 | CAP16_UA_ADVERT | CAP16_MULTI_CONTAINER | CAP16_FAD_SEMANTICS_2;
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();

        // 1) StructureLsa (type 10)
        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 7,
            caps16: caps,
            attr_gen16: 3,
            entries: vec![StructureAdjEntry {
                peer_id: n2,
                ua_sid: default_ua_sid(n2),
                flags: 2,
                effective_mtu: 1420,
                capacity_mbps_x10: 10_000,
                transports: vec![
                    StructureTransportEntry { tx_id: TransportId::PRIMARY, flags: 1, effective_mtu: 1420 },
                    StructureTransportEntry { tx_id: TransportId::new(2).unwrap(), flags: 1, effective_mtu: 1400 },
                ],
            }],
        };
        assert_eq!(sp.entries[0].ua_sid, 0xE002);
        let swire = encode_v3_structure_lsa(&sp, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&swire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("StructureLsa verify failed");
        };
        assert_eq!(decode_structure_lsa_payload(&hdr, payload).unwrap(), sp);

        // 2) MetricLsa (type 11) + drift extrapolation
        let mp = MetricLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 8,
            caps16: caps,
            frag_idx: 0,
            frag_cnt: 0,
            entries: vec![MetricAdjEntry {
                peer_id: n2,
                flags: 2,
                peer_epoch: 200,
                raw_offset_ns: 15_000_000,
                baseline_offset_ns: 12_000_000,
                baseline_slope_ns_per_s: 50_000, // +50 us/s drift
                p95_offset_ns: 16_000_000,
                jitter_us: 250,
                loss_long_ppm: 100,
                loss_short_ppm: 0,
                residual_mbps_x10: 8500,
                indep_rtt_us: 24_000,
            }],
        };
        assert_eq!(mp.entries[0].extrapolated_baseline_ns(10), 12_500_000);
        assert!(!mp.entries[0].exceeds_metric_significance(14_000_000, 10)); // +1.5 ms < 5 ms
        assert!(mp.entries[0].exceeds_metric_significance(18_000_000, 10)); // +5.5 ms >= 5 ms
        let mwire = encode_v3_metric_lsa(&mp, caps, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&mwire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("MetricLsa verify failed");
        };
        assert_eq!(decode_metric_lsa_payload(&hdr, payload).unwrap(), mp);

        // 3) Csnp (type 12) + StructureAck (type 13) p2p pair-MAC
        let pair_key = vr2.pair_mac_key(n1).unwrap();
        let csnp = CsnpPacket {
            src: n1,
            dst: n2,
            boot_epoch: 100,
            seq: 1,
            range_start: 1,
            range_end: u16::MAX,
            entries: vec![CsnpEntry { origin: n1, boot_epoch: 100, seq: 7 }],
        };
        let cwire = encode_v3_csnp(&csnp, caps, &pair_key).unwrap();
        let (ch, cp) = verify_v3_p2p_frame(&cwire, &vr2, &mut cnt).unwrap();
        assert_eq!(decode_csnp_payload(&ch, cp).unwrap(), csnp);

        let ack = StructureAckPacket {
            src: n1,
            dst: n2,
            boot_epoch: 100,
            seq: 2,
            acked_origin: n2,
            acked_boot_epoch: 200,
            acked_seq: 11,
        };
        let awire = encode_v3_structure_ack(&ack, caps, &pair_key).unwrap();
        let (ah, ap) = verify_v3_p2p_frame(&awire, &vr2, &mut cnt).unwrap();
        assert_eq!(decode_structure_ack_payload(&ah, ap).unwrap(), ack);

        // 4) DynFloodTopo (type 14) format-defined only
        let df = DynFloodTopoPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 9,
            area_leader: n1,
            topo_gen: 1,
            enabled_edges: vec![(n1, n2)],
        };
        let dwire = encode_v3_dyn_flood_topo(&df, caps, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&dwire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("DynFloodTopo verify failed");
        };
        assert_eq!(decode_dyn_flood_topo_payload(&hdr, payload).unwrap(), df);
    }

    #[test]
    fn csnp_repairs_lost_structure_lsa() {
        let (id1, _id2, _vr1, vr2) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut db1 = StructureDb::new(300, 64);
        let mut db2 = StructureDb::new(300, 64);

        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 50,
            seq: 3,
            caps16: CAP16_V3 | CAP16_UA_ADVERT,
            attr_gen16: 1,
            entries: vec![StructureAdjEntry {
                peer_id: n2,
                ua_sid: default_ua_sid(n2),
                flags: 2,
                effective_mtu: 1420,
                capacity_mbps_x10: 5000,
                transports: vec![],
            }],
        };
        let wire = encode_v3_structure_lsa(&sp, &id1).unwrap();
        assert!(db1.accept(sp.clone(), wire, 1_000_000_000));
        // Simulate lost flood packet: db2 does NOT have n1's StructureLsa.
        assert!(db2.get(n1).is_none());

        // Node 2 sends periodic CSNP (empty summary of n1) -> Node 1 diffs and sends repair frame!
        let mut seq2 = 0u32;
        let peer_csnp = CsnpPacket {
            src: n2,
            dst: n1,
            boot_epoch: 60,
            seq: 1,
            range_start: 1,
            range_end: u16::MAX,
            entries: vec![],
        };
        let _ = db2.build_csnp_packets(n2, n1, 60, &mut seq2);
        let repairs = db1.diff_csnp_missing_for_peer(&peer_csnp);
        assert_eq!(repairs.len(), 1);

        // Node 2 verifies the replayed origin-signed wire and repairs its StructureDb!
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&repairs[0], &vr2, &mut lim, &mut cnt, 2_000_000_000, |_| false)
        else {
            panic!("repair frame failed Ed25519 verify");
        };
        let dec = decode_structure_lsa_payload(&hdr, payload).unwrap();
        assert!(db2.accept(dec, repairs[0].clone(), 2_000_000_000));
        assert_eq!(db2.get(n1).unwrap().packet, sp);

        // Next CSNP from Node 2 now includes n1@(50, 3) -> diff produces 0 repairs!
        let csnps = db2.build_csnp_packets(n2, n1, 60, &mut seq2);
        assert_eq!(csnps.len(), 1);
        assert!(db1.diff_csnp_missing_for_peer(&csnps[0]).is_empty());
    }

    #[test]
    fn multi_container_disabled_without_stage0_pass() {
        assert!(stage0_multi_container_verified_for_kernel("6.12.117+deb13-cloud-amd64"));
        assert!(stage0_multi_container_verified_for_kernel("7.0.14-34-pve"));
        assert!(!stage0_multi_container_verified_for_kernel("6.6.44-lts"));
        assert!(!stage0_multi_container_verified_for_kernel("6.1.0-28-amd64"));
        assert!(!stage0_multi_container_verified_for_kernel(""));
    }

    /// P0-2 gate: multi-chunk CSNP at N=300 (5 chunks) produces 0 repairs when synced and
    /// repairs ONLY the 1 missing origin when a single entry is deleted.
    #[test]
    fn csnp_multi_chunk_n300_zero_repairs_when_synced() {
        let mut db1 = StructureDb::new(300, 512);
        let mut db2 = StructureDb::new(300, 512);
        for i in 1u16..=300 {
            let orig = NodeId::new(i).unwrap();
            let sp = StructureLsaPacket {
                origin: orig,
                ttl: 4,
                boot_epoch: 10,
                seq: 1,
                caps16: CAP16_V3,
                attr_gen16: 0,
                entries: Vec::new(),
            };
            db1.accept(sp.clone(), vec![i as u8], 1_000_000_000);
            if i != 137 {
                db2.accept(sp, vec![i as u8], 1_000_000_000);
            }
        }
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut seq = 0u32;
        let chunks = db2.build_csnp_packets(n2, n1, 10, &mut seq);
        assert_eq!(chunks.len(), 5);
        let mut repairs = Vec::new();
        for c in &chunks {
            repairs.extend(db1.diff_csnp_missing_for_peer(c));
        }
        assert_eq!(repairs.len(), 1, "expected exactly 1 repair for missing origin 137");
        assert_eq!(repairs[0], vec![137u8]);

        // Once origin 137 is present in db2, all 5 chunks produce 0 repairs.
        db2.accept(db1.get(NodeId::new(137).unwrap()).unwrap().packet.clone(), vec![137], 2_000_000_000);
        let synced_chunks = db2.build_csnp_packets(n2, n1, 10, &mut seq);
        assert_eq!(synced_chunks.len(), 5);
        for c in &synced_chunks {
            assert!(db1.diff_csnp_missing_for_peer(c).is_empty());
        }
    }
}
