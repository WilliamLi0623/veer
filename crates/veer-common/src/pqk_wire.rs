// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust wire codec, fragment reassembler, and hybrid BLAKE3 key schedule for `veer-pqk/1`
//! (`v0.7.0` Wave 2 PR 5).
//!
//! Deliberately depends ONLY on `blake3` (no `ml-kem` dependency in `veer-common` or `veerctl`).
//! Every UDP datagram is strictly `<= 1,232 B` (IPv6 1280 - 40 - 8, Invariant W4) and carries
//! magic `"VPQK"` on its own isolated UDP port so the probe/LSA RX path never parses PQK frames.

use crate::types::NodeId;
use std::collections::BTreeMap;

/// 4-byte protocol magic identifying `veer-pqk/1` datagrams (Invariant W4).
pub const PQK_MAGIC: [u8; 4] = *b"VPQK";
/// Protocol version byte.
pub const PQK_VERSION: u8 = 1;
/// Fixed 24-byte `veer-pqk/1` datagram header length.
pub const PQK_HEADER_LEN: usize = 24;
/// Maximum UDP payload size per datagram (IPv6 minimum MTU 1280 - 40 IPv6 - 8 UDP = 1232 B).
pub const PQK_MAX_UDP_PAYLOAD: usize = 1232;
/// Maximum payload bytes carried in a single fragment (`1232 - 24 = 1208 B`).
pub const PQK_MAX_FRAG_PAYLOAD: usize = PQK_MAX_UDP_PAYLOAD - PQK_HEADER_LEN;
/// Maximum fragments per message (`M1` and `M2` fit in 2 fragments).
pub const PQK_MAX_FRAGS: u8 = 2;

/// Flag bit 0: drain rotation (commits both sides to an all-zero PSK for clean decommission).
pub const PQK_FLAG_DRAIN: u8 = 1 << 0;

/// M4 `ACK` status codes.
pub const PQK_ACK_INSTALLED: u8 = 0;
pub const PQK_ACK_NACK: u8 = 1;

/// ML-KEM-768 encapsulation key byte length (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext byte length (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Ed25519 signature byte length.
pub const PQK_SIG_LEN: usize = 64;

/// M1 `INIT` body length: `rot_seq(4) + boot_epoch(8) + x25519_e(32) + mlkem768_ek(1184) = 1228 B`.
pub const PQK_M1_BODY_LEN: usize = 4 + 8 + 32 + MLKEM768_EK_LEN;
/// M1 full reassembled payload length (body + Ed25519 signature = 1292 B).
pub const PQK_M1_FULL_LEN: usize = PQK_M1_BODY_LEN + PQK_SIG_LEN;
/// M2 `RESP` body length: `rot_seq(4) + boot_epoch(8) + x25519_e(32) + mlkem768_ct(1088) + h_m1(32) = 1164 B`.
pub const PQK_M2_BODY_LEN: usize = 4 + 8 + 32 + MLKEM768_CT_LEN + 32;
/// M2 full reassembled payload length (body + Ed25519 signature = 1228 B).
pub const PQK_M2_FULL_LEN: usize = PQK_M2_BODY_LEN + PQK_SIG_LEN;
/// M3 `COMMIT` body length: `rot_seq(4) + confirm(32) = 36 B` (total UDP payload 60 B).
pub const PQK_M3_BODY_LEN: usize = 4 + 32;
/// M4 `ACK` body length: `rot_seq(4) + status(1) + confirm(32) = 37 B` (total UDP payload 61 B).
pub const PQK_M4_BODY_LEN: usize = 4 + 1 + 32;

/// Reassembly timeout per `(peer_id, tx_id)` slot (2 seconds in nanoseconds).
pub const PQK_REASSEMBLY_TIMEOUT_NS: u64 = 2_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PqkMsgType {
    Init = 1,
    Resp = 2,
    Commit = 3,
    Ack = 4,
}

impl PqkMsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Init),
            2 => Some(Self::Resp),
            3 => Some(Self::Commit),
            4 => Some(Self::Ack),
            _ => None,
        }
    }

    pub const fn expected_full_len(self) -> usize {
        match self {
            Self::Init => PQK_M1_FULL_LEN,
            Self::Resp => PQK_M2_FULL_LEN,
            Self::Commit => PQK_M3_BODY_LEN,
            Self::Ack => PQK_M4_BODY_LEN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqkWireError {
    TooShort,
    TooLong,
    BadMagic,
    BadVersion,
    BadMsgType,
    BadFrag,
    BadNodeId,
    BadLength,
    BadStatus,
}

/// 24-byte `veer-pqk/1` datagram header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqkHeader {
    pub msg_type: PqkMsgType,
    pub frag_idx: u8,
    pub frag_cnt: u8,
    pub flags: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub tx_id: u8,
    pub session_id: u64,
}

impl PqkHeader {
    pub fn encode(&self) -> [u8; PQK_HEADER_LEN] {
        let mut out = [0u8; PQK_HEADER_LEN];
        out[0..4].copy_from_slice(&PQK_MAGIC);
        out[4] = PQK_VERSION;
        out[5] = self.msg_type as u8;
        out[6] = ((self.frag_idx & 0x0f) << 4) | (self.frag_cnt & 0x0f);
        out[7] = self.flags;
        out[8..10].copy_from_slice(&self.src.get().to_be_bytes());
        out[10..12].copy_from_slice(&self.dst.get().to_be_bytes());
        out[12] = self.tx_id;
        // [13..16] reserved = 0
        out[16..24].copy_from_slice(&self.session_id.to_be_bytes());
        out
    }

    /// Canonical header bytes with `frag = 0` used inside Ed25519 M1/M2 signatures.
    pub fn canonical_for_sig(&self) -> [u8; PQK_HEADER_LEN] {
        let mut out = self.encode();
        out[6] = 0;
        out
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), PqkWireError> {
        if buf.len() < PQK_HEADER_LEN {
            return Err(PqkWireError::TooShort);
        }
        if buf.len() > PQK_MAX_UDP_PAYLOAD {
            return Err(PqkWireError::TooLong);
        }
        if buf[0..4] != PQK_MAGIC {
            return Err(PqkWireError::BadMagic);
        }
        if buf[4] != PQK_VERSION {
            return Err(PqkWireError::BadVersion);
        }
        let msg_type = PqkMsgType::from_u8(buf[5]).ok_or(PqkWireError::BadMsgType)?;
        let frag_idx = buf[6] >> 4;
        let frag_cnt = buf[6] & 0x0f;
        if frag_cnt == 0 || frag_cnt > PQK_MAX_FRAGS || frag_idx >= frag_cnt {
            return Err(PqkWireError::BadFrag);
        }
        if matches!(msg_type, PqkMsgType::Commit | PqkMsgType::Ack) && frag_cnt != 1 {
            return Err(PqkWireError::BadFrag);
        }
        let flags = buf[7];
        let src_raw = u16::from_be_bytes([buf[8], buf[9]]);
        let dst_raw = u16::from_be_bytes([buf[10], buf[11]]);
        let src = NodeId::new(src_raw).map_err(|_| PqkWireError::BadNodeId)?;
        let dst = NodeId::new(dst_raw).map_err(|_| PqkWireError::BadNodeId)?;
        let tx_id = buf[12];
        let session_id = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        Ok((
            Self {
                msg_type,
                frag_idx,
                frag_cnt,
                flags,
                src,
                dst,
                tx_id,
                session_id,
            },
            &buf[PQK_HEADER_LEN..],
        ))
    }
}

/// M1 `INIT` decoded body (`min -> max`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqkInitBody {
    pub rot_seq: u32,
    pub boot_epoch: u64,
    pub x25519_e: [u8; 32],
    pub mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
}

impl PqkInitBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQK_M1_BODY_LEN);
        out.extend_from_slice(&self.rot_seq.to_be_bytes());
        out.extend_from_slice(&self.boot_epoch.to_be_bytes());
        out.extend_from_slice(&self.x25519_e);
        out.extend_from_slice(&self.mlkem768_ek[..]);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PqkWireError> {
        if data.len() != PQK_M1_BODY_LEN {
            return Err(PqkWireError::BadLength);
        }
        let rot_seq = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let boot_epoch = u64::from_be_bytes(data[4..12].try_into().unwrap());
        let x25519_e: [u8; 32] = data[12..44].try_into().unwrap();
        let mut ek = Box::new([0u8; MLKEM768_EK_LEN]);
        ek.copy_from_slice(&data[44..44 + MLKEM768_EK_LEN]);
        Ok(Self {
            rot_seq,
            boot_epoch,
            x25519_e,
            mlkem768_ek: ek,
        })
    }
}

/// M2 `RESP` decoded body (`max -> min`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqkRespBody {
    pub rot_seq: u32,
    pub boot_epoch: u64,
    pub x25519_e: [u8; 32],
    pub mlkem768_ct: Box<[u8; MLKEM768_CT_LEN]>,
    pub h_m1: [u8; 32],
}

impl PqkRespBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQK_M2_BODY_LEN);
        out.extend_from_slice(&self.rot_seq.to_be_bytes());
        out.extend_from_slice(&self.boot_epoch.to_be_bytes());
        out.extend_from_slice(&self.x25519_e);
        out.extend_from_slice(&self.mlkem768_ct[..]);
        out.extend_from_slice(&self.h_m1);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PqkWireError> {
        if data.len() != PQK_M2_BODY_LEN {
            return Err(PqkWireError::BadLength);
        }
        let rot_seq = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let boot_epoch = u64::from_be_bytes(data[4..12].try_into().unwrap());
        let x25519_e: [u8; 32] = data[12..44].try_into().unwrap();
        let mut ct = Box::new([0u8; MLKEM768_CT_LEN]);
        ct.copy_from_slice(&data[44..44 + MLKEM768_CT_LEN]);
        let h_m1: [u8; 32] = data[44 + MLKEM768_CT_LEN..PQK_M2_BODY_LEN]
            .try_into()
            .unwrap();
        Ok(Self {
            rot_seq,
            boot_epoch,
            x25519_e,
            mlkem768_ct: ct,
            h_m1,
        })
    }
}

/// M3 `COMMIT` decoded body (`min -> max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqkCommitBody {
    pub rot_seq: u32,
    pub confirm: [u8; 32],
}

impl PqkCommitBody {
    pub fn encode(&self) -> [u8; PQK_M3_BODY_LEN] {
        let mut out = [0u8; PQK_M3_BODY_LEN];
        out[0..4].copy_from_slice(&self.rot_seq.to_be_bytes());
        out[4..36].copy_from_slice(&self.confirm);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PqkWireError> {
        if data.len() != PQK_M3_BODY_LEN {
            return Err(PqkWireError::BadLength);
        }
        let rot_seq = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let confirm: [u8; 32] = data[4..36].try_into().unwrap();
        Ok(Self { rot_seq, confirm })
    }
}

/// M4 `ACK` decoded body (`max -> min`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqkAckBody {
    pub rot_seq: u32,
    pub status: u8,
    pub confirm: [u8; 32],
}

impl PqkAckBody {
    pub fn encode(&self) -> [u8; PQK_M4_BODY_LEN] {
        let mut out = [0u8; PQK_M4_BODY_LEN];
        out[0..4].copy_from_slice(&self.rot_seq.to_be_bytes());
        out[4] = self.status;
        out[5..37].copy_from_slice(&self.confirm);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PqkWireError> {
        if data.len() != PQK_M4_BODY_LEN {
            return Err(PqkWireError::BadLength);
        }
        let rot_seq = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let status = data[4];
        if status != PQK_ACK_INSTALLED && status != PQK_ACK_NACK {
            return Err(PqkWireError::BadStatus);
        }
        let confirm: [u8; 32] = data[5..37].try_into().unwrap();
        Ok(Self {
            rot_seq,
            status,
            confirm,
        })
    }
}

/// Builds the exact Ed25519 signing input for M1 or M2:
/// `canonical_hdr(24 B with frag=0) || body || wg_pk_min(32 B) || wg_pk_max(32 B)`.
pub fn pqk_signing_input(
    hdr: &PqkHeader,
    body: &[u8],
    wg_pk_min: &[u8; 32],
    wg_pk_max: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQK_HEADER_LEN + body.len() + 64);
    out.extend_from_slice(&hdr.canonical_for_sig());
    out.extend_from_slice(body);
    out.extend_from_slice(wg_pk_min);
    out.extend_from_slice(wg_pk_max);
    out
}

/// Splits a full `veer-pqk/1` payload (`M1`/`M2` body+sig, or single-datagram `M3`/`M4`) into
/// 1 or 2 UDP datagrams, each strictly `<= 1,232 B` (Invariant W4).
pub fn encode_pqk_fragments(
    base_hdr: PqkHeader,
    full_payload: &[u8],
) -> Result<Vec<Vec<u8>>, PqkWireError> {
    if full_payload.len() != base_hdr.msg_type.expected_full_len() {
        return Err(PqkWireError::BadLength);
    }
    if full_payload.len() <= PQK_MAX_FRAG_PAYLOAD {
        let mut h = base_hdr;
        h.frag_idx = 0;
        h.frag_cnt = 1;
        let mut pkt = Vec::with_capacity(PQK_HEADER_LEN + full_payload.len());
        pkt.extend_from_slice(&h.encode());
        pkt.extend_from_slice(full_payload);
        return Ok(vec![pkt]);
    }
    // Split evenly across 2 fragments so both datagrams stay comfortably <= 1,232 B.
    let split = full_payload.len().div_ceil(2);
    if split > PQK_MAX_FRAG_PAYLOAD || full_payload.len() - split > PQK_MAX_FRAG_PAYLOAD {
        return Err(PqkWireError::TooLong);
    }
    let mut out = Vec::with_capacity(2);
    for (idx, chunk) in [&full_payload[..split], &full_payload[split..]]
        .into_iter()
        .enumerate()
    {
        let mut h = base_hdr;
        h.frag_idx = idx as u8;
        h.frag_cnt = 2;
        let mut pkt = Vec::with_capacity(PQK_HEADER_LEN + chunk.len());
        pkt.extend_from_slice(&h.encode());
        pkt.extend_from_slice(chunk);
        debug_assert!(pkt.len() <= PQK_MAX_UDP_PAYLOAD);
        out.push(pkt);
    }
    Ok(out)
}

/// Computes `h_M1 = blake3(m1_body)` bound into M2 `RESP`.
#[inline]
pub fn pqk_hash_m1(m1_body: &[u8]) -> [u8; 32] {
    *blake3::hash(m1_body).as_bytes()
}

/// Computes the hybrid transcript hash binding both KEM/DH messages, WireGuard static public keys,
/// and canonical node IDs:
/// `th = blake3_derive("veer-pqk/1/transcript", m1_body || m2_body || wg_pk_min || wg_pk_max || min_id || max_id)`.
pub fn pqk_transcript_hash(
    m1_body: &[u8],
    m2_body: &[u8],
    wg_pk_min: &[u8; 32],
    wg_pk_max: &[u8; 32],
    min_id: NodeId,
    max_id: NodeId,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("veer-pqk/1/transcript");
    h.update(m1_body);
    h.update(m2_body);
    h.update(wg_pk_min);
    h.update(wg_pk_max);
    h.update(&min_id.get().to_be_bytes());
    h.update(&max_id.get().to_be_bytes());
    *h.finalize().as_bytes()
}

/// Derives hybrid epoch secret `S_e = derive_key("veer-pqk/1/epoch-secret", ss_mlkem || ss_x25519 || th)`.
/// Secure if either ML-KEM-768 or X25519 holds.
pub fn pqk_derive_epoch_secret(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    th: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("veer-pqk/1/epoch-secret");
    h.update(ss_mlkem);
    h.update(ss_x25519);
    h.update(th);
    *h.finalize().as_bytes()
}

/// Derives next WireGuard PSK `PSK_next = derive_key("veer-pqk/1/wg-psk", S_e)`.
#[inline]
pub fn pqk_derive_wg_psk(s_e: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("veer-pqk/1/wg-psk", s_e)
}

/// Derives M3/M4 confirmation MAC key `K_confirm = derive_key("veer-pqk/1/confirm", S_e)`.
#[inline]
pub fn pqk_derive_confirm_key(s_e: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("veer-pqk/1/confirm", s_e)
}

/// Computes M3 `COMMIT` keyed BLAKE3 confirmation tag.
pub fn pqk_compute_m3_confirm(
    k_confirm: &[u8; 32],
    session_id: u64,
    rot_seq: u32,
    flags: u8,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(k_confirm);
    h.update(b"M3");
    h.update(&session_id.to_be_bytes());
    h.update(&rot_seq.to_be_bytes());
    h.update(&[flags]);
    *h.finalize().as_bytes()
}

/// Computes M4 `ACK` keyed BLAKE3 confirmation tag.
pub fn pqk_compute_m4_confirm(
    k_confirm: &[u8; 32],
    session_id: u64,
    rot_seq: u32,
    status: u8,
    flags: u8,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(k_confirm);
    h.update(b"M4");
    h.update(&session_id.to_be_bytes());
    h.update(&rot_seq.to_be_bytes());
    h.update(&[status, flags]);
    *h.finalize().as_bytes()
}

/// Constant-time 32-byte equality helper.
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone)]
struct ReassemblySlot {
    msg_type: PqkMsgType,
    flags: u8,
    session_id: u64,
    started_ns: u64,
    frag0: Option<Vec<u8>>,
    frag1: Option<Vec<u8>>,
}

/// Bounded fragment reassembler: at most 1 in-flight reassembly per `(peer_id, tx_id)`,
/// 2 s timeout, at most 2 fragments (`<= 2.6 KiB` per peer).
#[derive(Debug, Clone, Default)]
pub struct PqkReassembler {
    slots: BTreeMap<(NodeId, u8), ReassemblySlot>,
    max_slots: usize,
}

impl PqkReassembler {
    pub fn new(max_slots: usize) -> Self {
        Self {
            slots: BTreeMap::new(),
            max_slots: max_slots.max(16),
        }
    }

    /// Feeds one decoded header + fragment slice. Returns `Some((hdr, full_payload))` once complete.
    pub fn push(
        &mut self,
        hdr: PqkHeader,
        frag_payload: &[u8],
        now_ns: u64,
    ) -> Result<Option<(PqkHeader, Vec<u8>)>, PqkWireError> {
        let exp = hdr.msg_type.expected_full_len();
        if hdr.frag_cnt == 1 {
            if frag_payload.len() != exp {
                return Err(PqkWireError::BadLength);
            }
            return Ok(Some((hdr, frag_payload.to_vec())));
        }
        if frag_payload.is_empty() || frag_payload.len() > PQK_MAX_FRAG_PAYLOAD {
            return Err(PqkWireError::BadLength);
        }
        let key = (hdr.src, hdr.tx_id);
        let expired = self
            .slots
            .get(&key)
            .is_some_and(|s| now_ns.saturating_sub(s.started_ns) > PQK_REASSEMBLY_TIMEOUT_NS);
        if expired {
            self.slots.remove(&key);
        }
        let replace = self.slots.get(&key).is_none_or(|s| {
            s.session_id != hdr.session_id || s.msg_type != hdr.msg_type || s.flags != hdr.flags
        });
        if replace {
            if !self.slots.contains_key(&key) && self.slots.len() >= self.max_slots {
                self.expire(now_ns);
                if self.slots.len() >= self.max_slots {
                    if let Some(oldest) = self
                        .slots
                        .iter()
                        .min_by_key(|(_, s)| s.started_ns)
                        .map(|(&k, _)| k)
                    {
                        self.slots.remove(&oldest);
                    }
                }
            }
            self.slots.insert(
                key,
                ReassemblySlot {
                    msg_type: hdr.msg_type,
                    flags: hdr.flags,
                    session_id: hdr.session_id,
                    started_ns: now_ns,
                    frag0: None,
                    frag1: None,
                },
            );
        }
        let slot = self.slots.get_mut(&key).unwrap();
        match hdr.frag_idx {
            0 => slot.frag0 = Some(frag_payload.to_vec()),
            1 => slot.frag1 = Some(frag_payload.to_vec()),
            _ => return Err(PqkWireError::BadFrag),
        }
        if slot.frag0.is_some() && slot.frag1.is_some() {
            let done = self.slots.remove(&key).unwrap();
            let f0 = done.frag0.unwrap();
            let f1 = done.frag1.unwrap();
            if f0.len() + f1.len() != exp {
                return Err(PqkWireError::BadLength);
            }
            let mut full = Vec::with_capacity(exp);
            full.extend_from_slice(&f0);
            full.extend_from_slice(&f1);
            let mut out_hdr = hdr;
            out_hdr.frag_idx = 0;
            out_hdr.frag_cnt = 1;
            return Ok(Some((out_hdr, full)));
        }
        Ok(None)
    }

    pub fn expire(&mut self, now_ns: u64) {
        self.slots
            .retain(|_, s| now_ns.saturating_sub(s.started_ns) <= PQK_REASSEMBLY_TIMEOUT_NS);
    }

    pub fn purge_peer(&mut self, peer: NodeId) {
        self.slots.retain(|&(p, _), _| p != peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqk1_fragments_le_1232() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();

        // M1 INIT: 1228 B body + 64 B sig = 1292 B -> 2 fragments, each <= 1232 B.
        let init = PqkInitBody {
            rot_seq: 7,
            boot_epoch: 123456,
            x25519_e: [0x11; 32],
            mlkem768_ek: Box::new([0x22; MLKEM768_EK_LEN]),
        };
        let mut m1_full = init.encode();
        m1_full.extend_from_slice(&[0x33; PQK_SIG_LEN]);
        let h1 = PqkHeader {
            msg_type: PqkMsgType::Init,
            frag_idx: 0,
            frag_cnt: 2,
            flags: 0,
            src: n1,
            dst: n2,
            tx_id: 0,
            session_id: 0x0102_0304_0506_0708,
        };
        let m1_frags = encode_pqk_fragments(h1, &m1_full).unwrap();
        assert_eq!(m1_frags.len(), 2);
        for f in &m1_frags {
            assert!(
                f.len() <= PQK_MAX_UDP_PAYLOAD,
                "M1 fragment {} > 1232 B",
                f.len()
            );
        }
        let mut reasm = PqkReassembler::new(32);
        let (dh0, dp0) = PqkHeader::decode(&m1_frags[1]).unwrap(); // out-of-order frag 1 first
        assert!(reasm.push(dh0, dp0, 1_000_000).unwrap().is_none());
        let (dh1, dp1) = PqkHeader::decode(&m1_frags[0]).unwrap();
        let (_, got_m1) = reasm.push(dh1, dp1, 1_100_000).unwrap().unwrap();
        assert_eq!(got_m1, m1_full);
        assert_eq!(
            PqkInitBody::decode(&got_m1[..PQK_M1_BODY_LEN]).unwrap(),
            init
        );

        // M2 RESP: 1164 B body + 64 B sig = 1228 B -> 2 fragments, each <= 1232 B.
        let resp = PqkRespBody {
            rot_seq: 7,
            boot_epoch: 654321,
            x25519_e: [0x44; 32],
            mlkem768_ct: Box::new([0x55; MLKEM768_CT_LEN]),
            h_m1: pqk_hash_m1(&init.encode()),
        };
        let mut m2_full = resp.encode();
        m2_full.extend_from_slice(&[0x66; PQK_SIG_LEN]);
        let h2 = PqkHeader {
            msg_type: PqkMsgType::Resp,
            frag_idx: 0,
            frag_cnt: 2,
            flags: 0,
            src: n2,
            dst: n1,
            tx_id: 0,
            session_id: 0x0102_0304_0506_0708,
        };
        let m2_frags = encode_pqk_fragments(h2, &m2_full).unwrap();
        assert_eq!(m2_frags.len(), 2);
        for f in &m2_frags {
            assert!(
                f.len() <= PQK_MAX_UDP_PAYLOAD,
                "M2 fragment {} > 1232 B",
                f.len()
            );
        }

        // M3 COMMIT = 60 B, M4 ACK = 61 B (single datagram).
        let m3 = encode_pqk_fragments(
            PqkHeader {
                msg_type: PqkMsgType::Commit,
                frag_idx: 0,
                frag_cnt: 1,
                flags: 0,
                src: n1,
                dst: n2,
                tx_id: 0,
                session_id: 99,
            },
            &PqkCommitBody {
                rot_seq: 7,
                confirm: [0x77; 32],
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(m3.len(), 1);
        assert_eq!(m3[0].len(), 60);

        let m4 = encode_pqk_fragments(
            PqkHeader {
                msg_type: PqkMsgType::Ack,
                frag_idx: 0,
                frag_cnt: 1,
                flags: 0,
                src: n2,
                dst: n1,
                tx_id: 0,
                session_id: 99,
            },
            &PqkAckBody {
                rot_seq: 7,
                status: PQK_ACK_INSTALLED,
                confirm: [0x88; 32],
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(m4.len(), 1);
        assert_eq!(m4[0].len(), 61);
    }

    #[test]
    fn pqk1_hybrid_kdf_kat() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let th = pqk_transcript_hash(b"m1-body", b"m2-body", &[0x11; 32], &[0x22; 32], n1, n2);
        let ss_mlkem = [0xaa; 32];
        let ss_x25519 = [0xbb; 32];
        let s_e = pqk_derive_epoch_secret(&ss_mlkem, &ss_x25519, &th);
        let psk = pqk_derive_wg_psk(&s_e);
        let k_c = pqk_derive_confirm_key(&s_e);
        assert_ne!(psk, k_c);
        assert_ne!(psk, s_e);

        // Domain separation + hybrid dependency: flipping 1 bit in EITHER ss_mlkem OR ss_x25519 changes S_e & PSK.
        let mut ss_m_flip = ss_mlkem;
        ss_m_flip[0] ^= 1;
        assert_ne!(pqk_derive_epoch_secret(&ss_m_flip, &ss_x25519, &th), s_e);
        let mut ss_x_flip = ss_x25519;
        ss_x_flip[31] ^= 1;
        assert_ne!(pqk_derive_epoch_secret(&ss_mlkem, &ss_x_flip, &th), s_e);

        // Deterministic KAT pinning: same inputs always produce the exact pinned golden hex bytes (Gate W2 P2-20).
        let th_hex = crate::identity::encode_hex(&th);
        let se_hex = crate::identity::encode_hex(&s_e);
        let psk_hex = crate::identity::encode_hex(&psk);
        let kc_hex = crate::identity::encode_hex(&k_c);
        let c3 = pqk_compute_m3_confirm(&k_c, 42, 1, 0);
        let c4 = pqk_compute_m4_confirm(&k_c, 42, 1, PQK_ACK_INSTALLED, 0);
        let c3_hex = crate::identity::encode_hex(&c3);
        let c4_hex = crate::identity::encode_hex(&c4);
        assert_eq!(
            (
                th_hex.as_str(),
                se_hex.as_str(),
                psk_hex.as_str(),
                kc_hex.as_str(),
                c3_hex.as_str(),
                c4_hex.as_str(),
            ),
            (
                "125b68e9f4f5aa8cfbac113b8f1b9eff3c532b785f679c346e2690e015d40b0e",
                "73c1ac9b51134993371bd42c0c14435e7b62bc28d1497c5496ca263e89ca1d42",
                "da99363de006f8d44f15b22bfef86b4709a4172b5c3a86a196707c689fdf711f",
                "473921aac211250a1feee5131e1f84c2f11cce59e8a7136a6e639691431e2c01",
                "bdd08726593ecdf730f53948313530f3874127399159fd47b46243c193edcb07",
                "5c03f2d17c75f4dd4021e6bf1aaf7b7295f5295ed7fec75458e1f439789e4b0a",
            )
        );
        assert_ne!(c3, c4);
        assert!(ct_eq_32(&c3, &pqk_compute_m3_confirm(&k_c, 42, 1, 0)));
    }

    #[test]
    fn pqk1_transcript_binds_wg_pubkeys() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let pk_a = [0x10; 32];
        let pk_b = [0x20; 32];
        let mut pk_b_alt = pk_b;
        pk_b_alt[0] ^= 0x80;
        let th1 = pqk_transcript_hash(b"m1", b"m2", &pk_a, &pk_b, n1, n2);
        let th2 = pqk_transcript_hash(b"m1", b"m2", &pk_a, &pk_b_alt, n1, n2);
        let th3 = pqk_transcript_hash(b"m1", b"m2", &pk_b, &pk_a, n1, n2);
        assert_ne!(th1, th2, "transcript must bind wg_pk_max");
        assert_ne!(
            th1, th3,
            "transcript must bind ordered (wg_pk_min, wg_pk_max)"
        );
    }
}
