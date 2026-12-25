// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frozen `veer/v3` single wire epoch frame layout, capability bits, and dedup-before-verify
//! authentication pipeline (`O5`, Veer v0.6.0).
//!
//! Frame layout (32-byte header + `payload_len` bytes + trailer):
//! - `0`:      `ver = 3`
//! - `1`:      `ttl` (excluded from sig/MAC; receivers reject `ttl > ttl_init`)
//! - `2`:      `msg_type` (v2 types `1, 3..=9` reused; NEW `10..=14`)
//! - `3`:      `ttl_init` (signed)
//! - `4..6`:   `node_id` (`u16` BE)
//! - `6..8`:   `caps16` (`u16` BE)
//! - `8..16`:  `boot_epoch` (`u64` BE)
//! - `16..20`: `seq` (`u32` BE)
//! - `20`:     `probe_interval_log2` (`u8`, probes only H17; 0 elsewhere)
//! - `21`:     `frag` (`(frag_idx << 4) | (frag_cnt & 0x0f)`, 0 when unfragmented)
//! - `22..24`: `payload_len` (`u16` BE)
//! - `24..32`: reserved (zero)
//! - trailer:  64 B Ed25519 signature (flooded types) or 16 B BLAKE3 keyed pair MAC (p2p types)

use crate::identity::{
    verify_ed25519_sig, IdentityVerifyCounters, IngressVerifyDamper, NodeIdentity,
    OriginVerifyLimiter, RegistryLookup, VerifiedRegistry,
};
use crate::types::NodeId;
use crate::wire::{decode_v2_body_unauthenticated, MsgType, Packet, WireError, AUTH_TAG_LEN};
use std::time::Instant;

pub const PROTOCOL_VERSION_V3: u8 = 3;
pub const V3_HEADER_LEN: usize = 32;
pub const V3_SIG_LEN: usize = 64;
pub const V3_MAC_LEN: usize = 16;

// Frozen caps16 bit allocation (`docs/plans/v0.6.0.md` §2.5).
pub const CAP16_FLEX_ALGO: u16 = 1 << 0;
pub const CAP16_WG_NAT: u16 = 1 << 1;
pub const CAP16_MULTI_TRANSPORT: u16 = 1 << 2;
pub const CAP16_V3: u16 = 1 << 3;
pub const CAP16_UA_ADVERT: u16 = 1 << 4;
pub const CAP16_MULTI_CONTAINER: u16 = 1 << 5;
/// Reserved for v0.7 Route C `End.DX2`; never set in v0.6.
pub const CAP16_END_DX2: u16 = 1 << 6;
pub const CAP16_ADAPTIVE_PROBE: u16 = 1 << 7;
/// Reserved for v0.8 RFC 9667 dynamic flooding; never set in v0.6.
pub const CAP16_DYN_FLOOD: u16 = 1 << 8;
/// SPT-DAG Flex-Algo semantics (`A4`, PR 12).
pub const CAP16_FAD_SEMANTICS_2: u16 = 1 << 9;

/// Returns `true` for flooded v3 message types authenticated with a 64 B Ed25519 signature,
/// `false` for point-to-point types authenticated with a 16 B X25519+BLAKE3 pair MAC.
#[inline]
pub const fn is_v3_flooded_type(msg_type: MsgType) -> bool {
    matches!(
        msg_type,
        MsgType::EdgeLsa
            | MsgType::FlexAlgo
            | MsgType::EndpointObserve
            | MsgType::PunchCoord
            | MsgType::EdgeAttr
            | MsgType::EdgeTransport
            | MsgType::StructureLsa
            | MsgType::MetricLsa
            | MsgType::DynFloodTopo
    )
}

#[inline]
pub const fn v3_trailer_len(msg_type: MsgType) -> usize {
    if is_v3_flooded_type(msg_type) {
        V3_SIG_LEN
    } else {
        V3_MAC_LEN
    }
}

/// Decoded 32-byte frozen `veer/v3` frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3Header {
    pub ttl: u8,
    pub msg_type: MsgType,
    pub ttl_init: u8,
    pub node_id: NodeId,
    pub caps16: u16,
    pub boot_epoch: u64,
    pub seq: u32,
    pub probe_interval_log2: u8,
    pub frag: u8,
    pub payload_len: u16,
}

impl V3Header {
    #[inline]
    pub const fn frag_idx(&self) -> u8 {
        self.frag >> 4
    }

    #[inline]
    pub const fn frag_cnt(&self) -> u8 {
        self.frag & 0x0f
    }

    #[inline]
    pub const fn pack_frag(frag_idx: u8, frag_cnt: u8) -> u8 {
        ((frag_idx & 0x0f) << 4) | (frag_cnt & 0x0f)
    }

    pub fn write_to(&self, out: &mut [u8; V3_HEADER_LEN]) {
        out[0] = PROTOCOL_VERSION_V3;
        out[1] = self.ttl;
        out[2] = self.msg_type as u8;
        out[3] = self.ttl_init;
        out[4..6].copy_from_slice(&self.node_id.get().to_be_bytes());
        out[6..8].copy_from_slice(&self.caps16.to_be_bytes());
        out[8..16].copy_from_slice(&self.boot_epoch.to_be_bytes());
        out[16..20].copy_from_slice(&self.seq.to_be_bytes());
        out[20] = self.probe_interval_log2;
        out[21] = self.frag;
        out[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        out[24..32].fill(0);
    }
}

/// Step 1 of the v3 verification pipeline: zero-crypto length, version, TTL, and field check.
pub fn parse_v3_header(buf: &[u8]) -> Result<(V3Header, &[u8], &[u8]), WireError> {
    if buf.len() < V3_HEADER_LEN + V3_MAC_LEN {
        return Err(WireError::TooShort);
    }
    if buf[0] != PROTOCOL_VERSION_V3 {
        return Err(WireError::BadVersion(buf[0]));
    }
    let ttl = buf[1];
    let msg_type = MsgType::from_u8_v3(buf[2]).ok_or(WireError::UnknownType(buf[2]))?;
    let ttl_init = buf[3];
    if ttl == 0 || ttl_init == 0 || ttl > ttl_init || ttl_init > 16 {
        return Err(WireError::BadLength);
    }
    let node_id =
        NodeId::new(u16::from_be_bytes([buf[4], buf[5]])).map_err(WireError::BadNodeId)?;
    let caps16 = u16::from_be_bytes([buf[6], buf[7]]);
    let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
    if boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    let seq = u32::from_be_bytes(buf[16..20].try_into().unwrap());
    if seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    let probe_interval_log2 = buf[20];
    let frag = buf[21];
    let payload_len = u16::from_be_bytes([buf[22], buf[23]]);
    // Reserved bytes 24..32 must be zero on wire.
    if buf[24..32] != [0u8; 8] {
        return Err(WireError::BadLength);
    }
    let trailer_len = v3_trailer_len(msg_type);
    let expected_total = V3_HEADER_LEN + (payload_len as usize) + trailer_len;
    if buf.len() != expected_total {
        return Err(WireError::BadLength);
    }
    let payload = &buf[V3_HEADER_LEN..V3_HEADER_LEN + (payload_len as usize)];
    let trailer = &buf[V3_HEADER_LEN + (payload_len as usize)..];
    Ok((
        V3Header {
            ttl,
            msg_type,
            ttl_init,
            node_id,
            caps16,
            boot_epoch,
            seq,
            probe_interval_log2,
            frag,
            payload_len,
        },
        payload,
        trailer,
    ))
}

/// Decrements TTL (`buf[1]`) in place on a v3 flooded frame without invalidating the origin's
/// Ed25519 signature (because `buf[1]` is masked to 0 during signing and verification).
pub fn decrement_v3_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() < V3_HEADER_LEN + V3_SIG_LEN || buf[0] != PROTOCOL_VERSION_V3 {
        return None;
    }
    let ttl = buf[1];
    let ttl_init = buf[3];
    if ttl <= 1 || ttl > ttl_init {
        return None;
    }
    buf[1] = ttl - 1;
    Some(buf[1])
}

/// Encodes a flooded v3 frame authenticated with a 64 B Ed25519 signature (with `buf[1]` masked to 0).
pub fn encode_v3_flooded_frame(
    mut hdr: V3Header,
    payload: &[u8],
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    if !is_v3_flooded_type(hdr.msg_type) {
        return Err(WireError::UnknownType(hdr.msg_type as u8));
    }
    if hdr.ttl == 0 || hdr.ttl_init == 0 || hdr.ttl > hdr.ttl_init || hdr.ttl_init > 16 {
        return Err(WireError::BadLength);
    }
    let plen = u16::try_from(payload.len()).map_err(|_| WireError::BadLength)?;
    hdr.payload_len = plen;
    let body_len = V3_HEADER_LEN + payload.len();
    let mut out = Vec::with_capacity(body_len + V3_SIG_LEN);
    let mut hbuf = [0u8; V3_HEADER_LEN];
    hdr.write_to(&mut hbuf);
    hbuf[1] = 0; // mask TTL for signing
    out.extend_from_slice(&hbuf);
    out.extend_from_slice(payload);
    let sig = identity.sign(&out);
    out[1] = hdr.ttl; // restore wire TTL
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Encodes a point-to-point v3 frame authenticated with a 16 B X25519+BLAKE3 pair MAC
/// (with `buf[1]` masked to 0).
pub fn encode_v3_p2p_frame(
    mut hdr: V3Header,
    payload: &[u8],
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if is_v3_flooded_type(hdr.msg_type) {
        return Err(WireError::UnknownType(hdr.msg_type as u8));
    }
    if hdr.ttl == 0 || hdr.ttl_init == 0 || hdr.ttl > hdr.ttl_init || hdr.ttl_init > 16 {
        return Err(WireError::BadLength);
    }
    let plen = u16::try_from(payload.len()).map_err(|_| WireError::BadLength)?;
    hdr.payload_len = plen;
    let body_len = V3_HEADER_LEN + payload.len();
    let mut out = Vec::with_capacity(body_len + V3_MAC_LEN);
    let mut hbuf = [0u8; V3_HEADER_LEN];
    hdr.write_to(&mut hbuf);
    out.extend_from_slice(&hbuf);
    out.extend_from_slice(payload);

    let mut hasher = blake3::Hasher::new_keyed(pair_mac_key);
    hasher.update(&out[..1]);
    hasher.update(&[0u8]);
    hasher.update(&out[2..body_len]);
    let hash = hasher.finalize();
    out.extend_from_slice(&hash.as_bytes()[..V3_MAC_LEN]);
    Ok(out)
}

/// Outcome of the dedup-before-verify pipeline for flooded v3 frames.
#[derive(Debug, PartialEq, Eq)]
pub enum V3FloodVerifyResult<'a> {
    Accepted { hdr: V3Header, payload: &'a [u8] },
    Malformed,
    UnknownNode,
    Revoked,
    Duplicate,
    IngressDamped,
    BudgetExceeded,
    BadSig,
}

/// Runs the strict dedup-before-verify pipeline for a flooded `veer/v3` frame (`O5`), without
/// per-ingress-peer damping (retained for direct callers and v0.6 KAT compatibility).
pub fn verify_v3_flooded_frame<'a, F>(
    buf: &'a [u8],
    registry: &VerifiedRegistry,
    limiter: &mut OriginVerifyLimiter,
    counters: &mut IdentityVerifyCounters,
    now_raw_ns: i64,
    is_dup: F,
) -> V3FloodVerifyResult<'a>
where
    F: FnOnce(&V3Header) -> bool,
{
    verify_v3_flooded_frame_inner(
        buf, None, registry, limiter, None, counters, now_raw_ns, is_dup,
    )
}

/// Runs the strict dedup-before-verify pipeline for a flooded `veer/v3` frame received from
/// adjacency `from_peer`, applying `W5 #5` per-ingress-peer verify damping between dedup and
/// the per-origin verify budget:
/// 1. Length/version/TTL check (`parse_v3_header`).
/// 2. Registry lookup (unknown or revoked drops before crypto).
/// 3. Duplicate/stale check via caller's `is_dup(&hdr)` callback (drops before crypto or budget).
/// 4. Per-ingress-peer damp check for relayed frames (`hdr.node_id != from_peer`).
/// 5. Per-origin verify budget (`OriginVerifyLimiter`: 64/s, burst 128).
/// 6. Ed25519 signature verification (TTL byte masked to 0), recording `verify_us_total`.
#[allow(clippy::too_many_arguments)]
pub fn verify_v3_flooded_frame_from_peer<'a, F>(
    buf: &'a [u8],
    from_peer: NodeId,
    registry: &VerifiedRegistry,
    limiter: &mut OriginVerifyLimiter,
    ingress_damper: &mut IngressVerifyDamper,
    counters: &mut IdentityVerifyCounters,
    now_raw_ns: i64,
    is_dup: F,
) -> V3FloodVerifyResult<'a>
where
    F: FnOnce(&V3Header) -> bool,
{
    verify_v3_flooded_frame_inner(
        buf,
        Some(from_peer),
        registry,
        limiter,
        Some(ingress_damper),
        counters,
        now_raw_ns,
        is_dup,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_v3_flooded_frame_inner<'a, F>(
    buf: &'a [u8],
    from_peer: Option<NodeId>,
    registry: &VerifiedRegistry,
    limiter: &mut OriginVerifyLimiter,
    ingress_damper: Option<&mut IngressVerifyDamper>,
    counters: &mut IdentityVerifyCounters,
    now_raw_ns: i64,
    is_dup: F,
) -> V3FloodVerifyResult<'a>
where
    F: FnOnce(&V3Header) -> bool,
{
    let Ok((hdr, payload, trailer)) = parse_v3_header(buf) else {
        return V3FloodVerifyResult::Malformed;
    };
    if !is_v3_flooded_type(hdr.msg_type) || trailer.len() != V3_SIG_LEN {
        return V3FloodVerifyResult::Malformed;
    }
    let entry = match registry.lookup(hdr.node_id) {
        RegistryLookup::Active(e) => e,
        RegistryLookup::Unknown => {
            counters.unknown_node = counters.unknown_node.saturating_add(1);
            return V3FloodVerifyResult::UnknownNode;
        }
        RegistryLookup::Revoked => {
            counters.revoked = counters.revoked.saturating_add(1);
            return V3FloodVerifyResult::Revoked;
        }
    };
    if is_dup(&hdr) {
        return V3FloodVerifyResult::Duplicate;
    }
    if let (Some(peer), Some(damper)) = (from_peer, ingress_damper.as_deref()) {
        if hdr.node_id != peer && damper.is_damped(peer, hdr.node_id, now_raw_ns) {
            counters.ingress_damped = counters.ingress_damped.saturating_add(1);
            return V3FloodVerifyResult::IngressDamped;
        }
    }
    if !limiter.allow(hdr.node_id, now_raw_ns) {
        counters.budget = counters.budget.saturating_add(1);
        return V3FloodVerifyResult::BudgetExceeded;
    }

    let body_len = V3_HEADER_LEN + payload.len();
    let sig: [u8; V3_SIG_LEN] = trailer.try_into().unwrap();
    let t0 = Instant::now();
    let ok = if body_len <= 1600 {
        let mut stack_buf = [0u8; 1600];
        stack_buf[..body_len].copy_from_slice(&buf[..body_len]);
        stack_buf[1] = 0; // mask TTL
        verify_ed25519_sig(&entry.ed25519_pk, &stack_buf[..body_len], &sig)
    } else {
        let mut heap_buf = buf[..body_len].to_vec();
        heap_buf[1] = 0;
        verify_ed25519_sig(&entry.ed25519_pk, &heap_buf, &sig)
    };
    let elapsed_us = t0.elapsed().as_micros() as u64;
    counters.verify_us_total = counters.verify_us_total.saturating_add(elapsed_us);

    if ok {
        counters.ok = counters.ok.saturating_add(1);
        V3FloodVerifyResult::Accepted { hdr, payload }
    } else {
        counters.bad_sig = counters.bad_sig.saturating_add(1);
        if let (Some(peer), Some(damper)) = (from_peer, ingress_damper) {
            damper.record_bad_sig(peer, hdr.node_id, now_raw_ns);
        }
        V3FloodVerifyResult::BadSig
    }
}

/// Which symmetric key verified a `veer/v3` point-to-point frame (`v0.7.0` Wave 2 PR 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairMacKeyKind {
    PqCur,
    PqPrev,
    Classic,
}

/// Constant-cardinality counters for `te_identity_pair_mac_total{key="pq_cur|pq_prev|classic"}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PairMacCounters {
    pub pq_cur: u64,
    pub pq_prev: u64,
    pub classic: u64,
}

#[inline]
fn verify_p2p_mac_with_key(buf: &[u8], body_len: usize, trailer: &[u8], key: &[u8; 32]) -> bool {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&buf[..1]);
    hasher.update(&[0u8]);
    hasher.update(&buf[2..body_len]);
    let expected = hasher.finalize();
    let exp = &expected.as_bytes()[..V3_MAC_LEN];
    let mut diff = 0u8;
    for i in 0..V3_MAC_LEN {
        diff |= exp[i] ^ trailer[i];
    }
    diff == 0
}

/// Verifies a point-to-point `veer/v3` frame trying `{pq_cur, pq_prev, pq_pending, classic}` in
/// strict order (`v0.7.0` Wave 2 PR 6 + Gate W2 P1-5). `pq_pending` covers the receive-only
/// candidate key held by `min` between sending M3 and receiving M4 so a lost M4 drops zero p2p
/// frames. When `allow_classic` is `false` (latched off after the first PQ-verified frame from
/// that peer), classical MACs are rejected until the latch resets on peer `boot_epoch` change or
/// `degraded_zero`.
pub fn verify_v3_p2p_frame_keys<'a>(
    buf: &'a [u8],
    registry: &VerifiedRegistry,
    pq_cur: Option<&[u8; 32]>,
    pq_prev: Option<&[u8; 32]>,
    pq_pending: Option<&[u8; 32]>,
    allow_classic: bool,
    counters: &mut IdentityVerifyCounters,
) -> Result<(V3Header, &'a [u8], PairMacKeyKind), WireError> {
    let (hdr, payload, trailer) = parse_v3_header(buf)?;
    if is_v3_flooded_type(hdr.msg_type) || trailer.len() != V3_MAC_LEN {
        return Err(WireError::BadLength);
    }
    let classic_key = match registry.lookup(hdr.node_id) {
        RegistryLookup::Active(e) => match e.pair_mac_key {
            Some(k) => k,
            None => return Err(WireError::BadAuth),
        },
        RegistryLookup::Unknown => {
            counters.unknown_node = counters.unknown_node.saturating_add(1);
            return Err(WireError::BadAuth);
        }
        RegistryLookup::Revoked => {
            counters.revoked = counters.revoked.saturating_add(1);
            return Err(WireError::BadAuth);
        }
    };
    let body_len = V3_HEADER_LEN + payload.len();
    if let Some(k) = pq_cur {
        if verify_p2p_mac_with_key(buf, body_len, trailer, k) {
            counters.ok = counters.ok.saturating_add(1);
            return Ok((hdr, payload, PairMacKeyKind::PqCur));
        }
    }
    if let Some(k) = pq_prev {
        if verify_p2p_mac_with_key(buf, body_len, trailer, k) {
            counters.ok = counters.ok.saturating_add(1);
            return Ok((hdr, payload, PairMacKeyKind::PqPrev));
        }
    }
    if let Some(k) = pq_pending {
        if verify_p2p_mac_with_key(buf, body_len, trailer, k) {
            counters.ok = counters.ok.saturating_add(1);
            return Ok((hdr, payload, PairMacKeyKind::PqCur));
        }
    }
    if allow_classic && verify_p2p_mac_with_key(buf, body_len, trailer, &classic_key) {
        counters.ok = counters.ok.saturating_add(1);
        return Ok((hdr, payload, PairMacKeyKind::Classic));
    }
    counters.bad_sig = counters.bad_sig.saturating_add(1);
    Err(WireError::BadAuth)
}

/// Verifies a point-to-point `veer/v3` frame (Probe, MtuProbe, Csnp, StructureAck) using the
/// pre-derived symmetric `veer/v3/pair-mac` BLAKE3 key from `VerifiedRegistry`.
pub fn verify_v3_p2p_frame<'a>(
    buf: &'a [u8],
    registry: &VerifiedRegistry,
    counters: &mut IdentityVerifyCounters,
) -> Result<(V3Header, &'a [u8]), WireError> {
    verify_v3_p2p_frame_keys(buf, registry, None, None, None, true, counters)
        .map(|(h, p, _)| (h, p))
}

/// Wraps an already-encoded v2 wire frame (types `1, 3..=9`) into a frozen `veer/v3` frame by
/// stripping the trailing 16 B v2 MAC and signing/MACing the v2 body under the 32 B v3 envelope.
pub fn wrap_v2_wire_as_v3_flooded(
    v2_wire: &[u8],
    hdr: V3Header,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    if v2_wire.len() <= AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let v2_body = &v2_wire[..v2_wire.len() - AUTH_TAG_LEN];
    encode_v3_flooded_frame(hdr, v2_body, identity)
}

/// Wraps an already-encoded v2 p2p frame (`Probe` / `MtuProbe`) into a frozen `veer/v3` p2p frame.
///
/// For non-ACK `MtuProbe` frames, trims `V3_HEADER_LEN` (32 B) of zero padding from the v2 body so
/// the transmitted v3 UDP payload preserves the exact target `probe_size` tested against the link MTU.
pub fn wrap_v2_wire_as_v3_p2p(
    v2_wire: &[u8],
    hdr: V3Header,
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if v2_wire.len() <= AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let mut v2_body = &v2_wire[..v2_wire.len() - AUTH_TAG_LEN];
    if hdr.msg_type == MsgType::MtuProbe && v2_body.len() >= 28 + V3_HEADER_LEN && v2_body[1] == 0 {
        v2_body = &v2_body[..v2_body.len() - V3_HEADER_LEN];
    }
    encode_v3_p2p_frame(hdr, v2_body, pair_mac_key)
}

/// Decodes a verified `veer/v3` frame payload for legacy types `1, 3..=9` into a [`Packet`],
/// enforcing that outer v3 header `(msg_type, node_id, boot_epoch)` matches inner fields and
/// applying the verified outer v3 `ttl`.
pub fn decode_v3_legacy_payload(hdr: &V3Header, payload: &[u8]) -> Result<Packet, WireError> {
    let mut pkt = decode_v2_body_unauthenticated(hdr.msg_type, payload)?;
    // Bind outer v3 authenticated header fields tightly to inner payload (anti-confusion check).
    match &mut pkt {
        Packet::Probe(p) => {
            if p.src != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
        }
        Packet::MtuProbe(p) => {
            if p.src != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
        }
        Packet::EdgeLsa(p) => {
            if p.origin != hdr.node_id
                || p.boot_epoch != hdr.boot_epoch
                || (p.lsa_seq as u32) != hdr.seq
                || (p.frag_idx & 0x0f) != hdr.frag_idx()
                || (p.frag_cnt & 0x0f) != hdr.frag_cnt()
            {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
            p.caps = (hdr.caps16 & 0x000f) as u8;
        }
        Packet::FlexAlgo(p) => {
            if p.origin != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
        }
        Packet::EndpointObserve(p) => {
            if p.origin != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
        }
        Packet::PunchCoord(p) => {
            if p.origin != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
        }
        Packet::EdgeAttr(p) => {
            if p.origin != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
        }
        Packet::EdgeTransport(p) => {
            if p.origin != hdr.node_id || p.boot_epoch != hdr.boot_epoch {
                return Err(WireError::BadAuth);
            }
            p.ttl = hdr.ttl;
        }
    }
    Ok(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{encode_hex, MeshRegistry, RegistryNodeRecord};
    use crate::wire::{encode_edge_lsa, encode_probe, EdgeLsaEntry, EdgeLsaPacket, ProbePacket};

    fn mk_mesh() -> (
        NodeIdentity,
        NodeIdentity,
        VerifiedRegistry,
        VerifiedRegistry,
    ) {
        let admin_seed = [0x99; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let id3 = NodeIdentity::from_seed([0x33; 32]).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["headend".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["relay".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 3,
                    ed25519_pk: encode_hex(&id3.ed25519_pk()),
                    roles: vec![],
                    revoked: true,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(1).unwrap(), &id1)
            .unwrap();
        let vr2 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(2).unwrap(), &id2)
            .unwrap();
        (id1, id2, vr1, vr2)
    }

    #[test]
    fn v3_header_kat_and_ttl_decrement_preserves_ed25519_sig() {
        let (id1, _, _, vr2) = mk_mesh();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let lsa = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 0x0102_0304_0506_0708,
            lsa_seq: 42,
            frag_idx: 0,
            frag_cnt: 1,
            caps: 0x0f,
            entries: vec![EdgeLsaEntry {
                peer_id: n2,
                flags: 2,
                peer_epoch: 1,
                raw_offset_ns: 10_000_000,
                baseline_offset_ns: 10_000_000,
                p95_offset_ns: 11_000_000,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 3000,
                residual_mbps_x10: 2900,
                effective_mtu: 1420,
                attr_gen16: 1,
                indep_rtt_us: 20_000,
            }],
        };
        let v2 = encode_edge_lsa(&lsa, &[0x55; 32]).unwrap();
        let hdr = V3Header {
            ttl: 4,
            msg_type: MsgType::EdgeLsa,
            ttl_init: 4,
            node_id: n1,
            caps16: CAP16_FLEX_ALGO | CAP16_WG_NAT | CAP16_MULTI_TRANSPORT | CAP16_V3,
            boot_epoch: lsa.boot_epoch,
            seq: 42,
            probe_interval_log2: 0,
            frag: V3Header::pack_frag(0, 1),
            payload_len: 0,
        };
        let mut wire = wrap_v2_wire_as_v3_flooded(&v2, hdr, &id1).unwrap();
        // Verify exact frozen 32-byte header offsets.
        assert_eq!(wire[0], 3); // ver = 3
        assert_eq!(wire[1], 4); // ttl
        assert_eq!(wire[2], 4); // EdgeLsa = 4
        assert_eq!(wire[3], 4); // ttl_init
        assert_eq!(&wire[4..6], &1u16.to_be_bytes());
        assert_eq!(&wire[6..8], &0x000fu16.to_be_bytes());
        assert_eq!(&wire[8..16], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&wire[16..20], &42u32.to_be_bytes());
        assert_eq!(wire[20], 0);
        assert_eq!(wire[21], 0x01);
        assert_eq!(&wire[24..32], &[0u8; 8]);
        assert_eq!(
            wire.len(),
            V3_HEADER_LEN + (v2.len() - AUTH_TAG_LEN) + V3_SIG_LEN
        );

        // Decrementing TTL in-place preserves Ed25519 signature!
        assert_eq!(decrement_v3_ttl_in_place(&mut wire), Some(3));
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();
        let res =
            verify_v3_flooded_frame(&wire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false);
        match res {
            V3FloodVerifyResult::Accepted { hdr: got, payload } => {
                assert_eq!(got.ttl, 3);
                assert_eq!(got.ttl_init, 4);
                let pkt = decode_v3_legacy_payload(&got, payload).unwrap();
                match pkt {
                    Packet::EdgeLsa(p) => {
                        assert_eq!(p.ttl, 3);
                        assert_eq!(p.entries.len(), 1);
                    }
                    _ => panic!("expected EdgeLsa"),
                }
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
        assert_eq!(cnt.ok, 1);

        // Raising TTL above ttl_init is rejected BEFORE crypto.
        let mut forged_ttl = wire.clone();
        forged_ttl[1] = 5;
        assert_eq!(
            verify_v3_flooded_frame(&forged_ttl, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                false
            }),
            V3FloodVerifyResult::Malformed
        );
    }

    #[test]
    fn v3_p2p_probe_roundtrip_and_tamper() {
        let (_, _, vr1, vr2) = mk_mesh();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let probe = ProbePacket {
            flags: 0,
            src: n1,
            dst: n2,
            active_tx_id: 1,
            probe_tx_id: 1,
            boot_epoch: 77,
            seq: 9,
            tx_mono_raw_ns: 123_456,
            echo_peer_epoch: 0,
            echo_seq: 0,
            echo_dwell_ns: 0,
        };
        let v2 = encode_probe(&probe, &[0x55; 32]).unwrap();
        let hdr = V3Header {
            ttl: 1,
            msg_type: MsgType::Probe,
            ttl_init: 1,
            node_id: n1,
            caps16: CAP16_V3,
            boot_epoch: 77,
            seq: 9,
            probe_interval_log2: 2,
            frag: 0,
            payload_len: 0,
        };
        let k12 = vr1.pair_mac_key(n2).unwrap();
        let mut wire = wrap_v2_wire_as_v3_p2p(&v2, hdr, &k12).unwrap();
        assert_eq!(wire[20], 2); // probe_interval_log2 preserved
        let mut cnt = IdentityVerifyCounters::default();
        let (got_hdr, payload) = verify_v3_p2p_frame(&wire, &vr2, &mut cnt).unwrap();
        assert_eq!(got_hdr.probe_interval_log2, 2);
        let pkt = decode_v3_legacy_payload(&got_hdr, payload).unwrap();
        assert_eq!(pkt, Packet::Probe(probe));
        assert_eq!(cnt.ok, 1);

        // Tamper 1 payload byte -> BadAuth + bad_sig counter incremented.
        wire[V3_HEADER_LEN + 5] ^= 0x01;
        assert!(verify_v3_p2p_frame(&wire, &vr2, &mut cnt).is_err());
        assert_eq!(cnt.bad_sig, 1);
    }

    #[test]
    fn dedup_before_verify_counts() {
        let (id1, _, _, vr2) = mk_mesh();
        let n1 = NodeId::new(1).unwrap();
        let n3_revoked = NodeId::new(3).unwrap();
        let n99_unknown = NodeId::new(99).unwrap();
        let hdr = V3Header {
            ttl: 4,
            msg_type: MsgType::EdgeLsa,
            ttl_init: 4,
            node_id: n1,
            caps16: CAP16_V3,
            boot_epoch: 10,
            seq: 1,
            probe_interval_log2: 0,
            frag: 0,
            payload_len: 0,
        };
        let wire = encode_v3_flooded_frame(hdr, b"payload", &id1).unwrap();
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();

        // 1) First copy verifies and accepts (ok=1).
        assert!(matches!(
            verify_v3_flooded_frame(&wire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false),
            V3FloodVerifyResult::Accepted { .. }
        ));
        assert_eq!(cnt.ok, 1);

        // 2) 1,000 duplicate copies (even with corrupted signatures!) drop BEFORE crypto & BEFORE budget!
        let mut bad_dup = wire.clone();
        bad_dup[V3_HEADER_LEN + 7] ^= 0xff;
        for _ in 0..1000 {
            assert_eq!(
                verify_v3_flooded_frame(&bad_dup, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                    true
                }),
                V3FloodVerifyResult::Duplicate
            );
        }
        assert_eq!(cnt.ok, 1);
        assert_eq!(cnt.bad_sig, 0);
        assert_eq!(cnt.budget, 0);

        // 3) Revoked and unknown nodes drop BEFORE crypto.
        let mut rev_hdr = hdr;
        rev_hdr.node_id = n3_revoked;
        let rev_wire = encode_v3_flooded_frame(rev_hdr, b"payload", &id1).unwrap();
        assert_eq!(
            verify_v3_flooded_frame(&rev_wire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                false
            }),
            V3FloodVerifyResult::Revoked
        );
        let mut unk_hdr = hdr;
        unk_hdr.node_id = n99_unknown;
        let unk_wire = encode_v3_flooded_frame(unk_hdr, b"payload", &id1).unwrap();
        assert_eq!(
            verify_v3_flooded_frame(&unk_wire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                false
            }),
            V3FloodVerifyResult::UnknownNode
        );
        assert_eq!(cnt.revoked, 1);
        assert_eq!(cnt.unknown_node, 1);
        assert_eq!(cnt.bad_sig, 0);
    }

    #[test]
    fn v3_mtu_probe_preserves_wire_length_and_roundtrips() {
        let (id1, _id2, _vr1, vr2) = mk_mesh();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let psk = [0x42; 32];
        let mp = crate::wire::MtuProbePacket {
            is_ack: false,
            src: n1,
            dst: n2,
            boot_epoch: 55,
            seq: 9,
            probe_size: 1392,
            echo_epoch: 0,
        };
        let v2_wire = crate::wire::encode_mtu_probe(&mp, &psk).unwrap();
        assert_eq!(v2_wire.len(), 1392);
        let pair_key = vr2.pair_mac_key(n1).unwrap();
        let hdr = V3Header {
            ttl: 1,
            msg_type: MsgType::MtuProbe,
            ttl_init: 1,
            node_id: n1,
            caps16: CAP16_V3,
            boot_epoch: 55,
            seq: 9,
            probe_interval_log2: 0,
            frag: 0,
            payload_len: 0,
        };
        let v3_wire = wrap_v2_wire_as_v3_p2p(&v2_wire, hdr, &pair_key).unwrap();
        // Exact DF-probed UDP payload length preserved!
        assert_eq!(v3_wire.len(), 1392);
        let mut cnt = IdentityVerifyCounters::default();
        let (vh, vp) = verify_v3_p2p_frame(&v3_wire, &vr2, &mut cnt).unwrap();
        assert_eq!(cnt.ok, 1);
        match decode_v3_legacy_payload(&vh, vp).unwrap() {
            Packet::MtuProbe(dec) => {
                assert!(!dec.is_ack);
                assert_eq!(dec.src, n1);
                assert_eq!(dec.dst, n2);
                assert_eq!(dec.probe_size, 1392);
                assert_eq!(dec.seq, 9);
            }
            other => panic!("unexpected packet: {other:?}"),
        }
        let _ = id1;
    }

    /// W5 #5: A rogue neighbor replaying 10,000 forged `seq` frames claiming origin X enters the
    /// 30 s ingress damp window after burst 8, preserving origin X's genuine verify budget via
    /// other peers while still letting the rogue neighbor's own-origin frames verify.
    #[test]
    fn ingress_damper_preserves_origin_budget() {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap(); // verifier
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap(); // rogue relay peer
        let id3 = NodeIdentity::from_seed([0x33; 32]).unwrap(); // victim origin X
        let id4 = NodeIdentity::from_seed([0x44; 32]).unwrap(); // honest relay peer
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
                RegistryNodeRecord {
                    node_id: 3,
                    ed25519_pk: encode_hex(&id3.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 4,
                    ed25519_pk: encode_hex(&id4.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), n1, &id1).unwrap();

        let mut lim = OriginVerifyLimiter::default();
        let mut damper = IngressVerifyDamper::default();
        let mut cnt = IdentityVerifyCounters::default();
        let t0 = 10_000_000_000i64;

        // Pre-build a base frame claiming origin n3, then mutate seq + corrupt sig 10,000 times.
        let mut forged = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::EdgeLsa,
                ttl_init: 4,
                node_id: n3,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 1,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            b"forged",
            &id2, // wrong key for n3!
        )
        .unwrap();

        for seq in 1u32..=10_000 {
            forged[16..20].copy_from_slice(&seq.to_be_bytes());
            let r = verify_v3_flooded_frame_from_peer(
                &forged,
                n2,
                &vr1,
                &mut lim,
                &mut damper,
                &mut cnt,
                t0,
                |_| false,
            );
            assert!(matches!(
                r,
                V3FloodVerifyResult::BadSig | V3FloodVerifyResult::IngressDamped
            ));
        }
        assert!(
            cnt.bad_sig <= 8,
            "expected <= 8 bad sigs before damp, got {}",
            cnt.bad_sig
        );
        assert_eq!(cnt.bad_sig + cnt.ingress_damped, 10_000);
        assert_eq!(
            cnt.budget, 0,
            "origin X verify budget must NOT be exhausted by rogue relay"
        );

        // Genuine signed frames from origin X (n3) arriving via honest peer n4 still verify cleanly!
        for seq in 1u32..=100 {
            let genuine = encode_v3_flooded_frame(
                V3Header {
                    ttl: 4,
                    msg_type: MsgType::EdgeLsa,
                    ttl_init: 4,
                    node_id: n3,
                    caps16: CAP16_V3,
                    boot_epoch: 10,
                    seq,
                    probe_interval_log2: 0,
                    frag: 0,
                    payload_len: 0,
                },
                b"genuine",
                &id3,
            )
            .unwrap();
            assert!(matches!(
                verify_v3_flooded_frame_from_peer(
                    &genuine,
                    n4,
                    &vr1,
                    &mut lim,
                    &mut damper,
                    &mut cnt,
                    t0,
                    |_| false,
                ),
                V3FloodVerifyResult::Accepted { .. }
            ));
        }
        assert_eq!(cnt.ok, 100);

        // Even while damped, own-origin genuine frames from n2 (`hdr.node_id == from_peer`) still verify!
        let own_n2 = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::EdgeLsa,
                ttl_init: 4,
                node_id: n2,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 1,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            b"own",
            &id2,
        )
        .unwrap();
        assert!(matches!(
            verify_v3_flooded_frame_from_peer(
                &own_n2,
                n2,
                &vr1,
                &mut lim,
                &mut damper,
                &mut cnt,
                t0,
                |_| false,
            ),
            V3FloodVerifyResult::Accepted { .. }
        ));

        // After 30 s, damping expires and genuine relayed frames via n2 verify again.
        let genuine_after = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::EdgeLsa,
                ttl_init: 4,
                node_id: n3,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 101,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            b"genuine-after",
            &id3,
        )
        .unwrap();
        assert!(matches!(
            verify_v3_flooded_frame_from_peer(
                &genuine_after,
                n2,
                &vr1,
                &mut lim,
                &mut damper,
                &mut cnt,
                t0 + 31_000_000_000,
                |_| false,
            ),
            V3FloodVerifyResult::Accepted { .. }
        ));
    }

    /// Gate W1 P1-6: rolling key rotation skew on origin X relayed via honest neighbor R must
    /// damp only `(R, X)` and NEVER damp unrelated origin Y relayed by R.
    #[test]
    fn registry_skew_does_not_damp_other_origins() {
        let admin = NodeIdentity::from_seed([0xAA; 32]).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap(); // honest relay R
        let id3_old = NodeIdentity::from_seed([0x33; 32]).unwrap(); // origin X old key on N1
        let id3_new = NodeIdentity::from_seed([0x34; 32]).unwrap(); // origin X rotated key on R
        let id4 = NodeIdentity::from_seed([0x44; 32]).unwrap(); // unrelated origin Y
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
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
                RegistryNodeRecord {
                    node_id: 3,
                    ed25519_pk: encode_hex(&id3_old.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 4,
                    ed25519_pk: encode_hex(&id4.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin([0xAA; 32]).unwrap();
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), n1, &id1).unwrap();
        let mut lim = OriginVerifyLimiter::default();
        let mut damper = IngressVerifyDamper::default();
        let mut cnt = IdentityVerifyCounters::default();
        let t0 = 10_000_000_000i64;

        // Honest relay n2 forwards 20 frames signed with n3's rotated key before n1 reloads.
        for seq in 1..=20u32 {
            let f = encode_v3_flooded_frame(
                V3Header {
                    ttl: 4,
                    msg_type: MsgType::EdgeLsa,
                    ttl_init: 4,
                    node_id: n3,
                    caps16: CAP16_V3,
                    boot_epoch: 10,
                    seq,
                    probe_interval_log2: 0,
                    frag: 0,
                    payload_len: 0,
                },
                b"rotated-x",
                &id3_new,
            )
            .unwrap();
            let _ = verify_v3_flooded_frame_from_peer(
                &f,
                n2,
                &vr1,
                &mut lim,
                &mut damper,
                &mut cnt,
                t0,
                |_| false,
            );
        }
        assert!(damper.is_damped(n2, n3, t0), "(n2, n3) must be damped");
        assert!(!damper.is_damped(n2, n4, t0), "(n2, n4) must NOT be damped");

        // Unrelated urgent frame from origin n4 relayed through n2 still verifies immediately.
        let urgent_y = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::EdgeLsa,
                ttl_init: 4,
                node_id: n4,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 1,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            b"urgent-link-down-y",
            &id4,
        )
        .unwrap();
        assert!(matches!(
            verify_v3_flooded_frame_from_peer(
                &urgent_y,
                n2,
                &vr1,
                &mut lim,
                &mut damper,
                &mut cnt,
                t0,
                |_| false
            ),
            V3FloodVerifyResult::Accepted { .. }
        ));
    }
}
