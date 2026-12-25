use crate::types::NodeId;
use std::fmt;

pub const PROTOCOL_VERSION: u8 = 2;
pub const AUTH_TAG_LEN: usize = 16;
/// Fixed 72-byte probe packet (v2 adds 64-bit ordered `boot_epoch` for strict replay resistance).
pub const PROBE_PACKET_LEN: usize = 72;
pub const MAX_LSA_ENTRIES: usize = 16;
pub const LSA_HEADER_LEN: usize = 24;
pub const LSA_ENTRY_LEN: usize = 60;
/// Fixed 60-byte Flex-Algo FAD-digest advertisement packet (MsgType 5: 44 B body + 16 B MAC).
pub const FLEX_ALGO_PACKET_LEN: usize = 60;
/// Fixed 88-byte WireGuard EndpointObserve packet (MsgType 6: 72 B body + 16 B MAC).
pub const ENDPOINT_OBSERVE_PACKET_LEN: usize = 88;
/// Fixed 100-byte WireGuard PunchCoord packet (MsgType 7: 84 B body + 16 B MAC).
pub const PUNCH_COORD_PACKET_LEN: usize = 100;
/// Stage 6B owner-originated EdgeAttr advertisement limits (MsgType 8).
pub const MAX_EDGE_ATTR_ENTRIES: usize = 16;
pub const MAX_SRLG_PER_EDGE: usize = 8;
pub const EDGE_ATTR_HEADER_LEN: usize = 24;
/// v0.4.0 receiver-originated Multi-Transport summary limits (MsgType 9).
pub const MAX_EDGE_TRANSPORT_ENTRIES: usize = 16;
pub const EDGE_TRANSPORT_HEADER_LEN: usize = 24;
pub const EDGE_TRANSPORT_METRIC_LEN: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Probe = 1,
    MtuProbe = 3,
    EdgeLsa = 4,
    FlexAlgo = 5,
    EndpointObserve = 6,
    PunchCoord = 7,
    EdgeAttr = 8,
    EdgeTransport = 9,
    /// `veer/v3` reliable structural LSA (`A3`, PR 12).
    StructureLsa = 10,
    /// `veer/v3` unacked metric + drift LSA (`A2`/`A3`, PR 12).
    MetricLsa = 11,
    /// `veer/v3` per-adjacency Complete Sequence Numbers PDU (`A3`, PR 12).
    Csnp = 12,
    /// `veer/v3` hop-by-hop StructureLsa ACK (`A3`, PR 12).
    StructureAck = 13,
    /// Reserved for RFC 9667 dynamic flooding topology (`v0.8`).
    DynFloodTopo = 14,
}

impl MsgType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Probe),
            3 => Some(Self::MtuProbe),
            4 => Some(Self::EdgeLsa),
            5 => Some(Self::FlexAlgo),
            6 => Some(Self::EndpointObserve),
            7 => Some(Self::PunchCoord),
            8 => Some(Self::EdgeAttr),
            9 => Some(Self::EdgeTransport),
            _ => None,
        }
    }

    pub fn from_u8_v3(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Probe),
            3 => Some(Self::MtuProbe),
            4 => Some(Self::EdgeLsa),
            5 => Some(Self::FlexAlgo),
            6 => Some(Self::EndpointObserve),
            7 => Some(Self::PunchCoord),
            8 => Some(Self::EdgeAttr),
            9 => Some(Self::EdgeTransport),
            10 => Some(Self::StructureLsa),
            11 => Some(Self::MetricLsa),
            12 => Some(Self::Csnp),
            13 => Some(Self::StructureAck),
            14 => Some(Self::DynFloodTopo),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    BadVersion(u8),
    UnknownType(u8),
    BadLength,
    BadNodeId(String),
    BadAuth,
    ZeroEpoch,
    ZeroSeq,
    TooManyEntries(usize),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WireError {}

/// Derives a per-node authentication subkey from the cluster root PSK and NodeId (zero-alloc stack buffer).
pub fn derive_node_key(root_psk: &[u8; 32], node_id: NodeId) -> [u8; 32] {
    let mut ctx = [0u8; 34];
    ctx[..32].copy_from_slice(root_psk);
    ctx[32..34].copy_from_slice(&node_id.get().to_be_bytes());
    let mut hasher = blake3::Hasher::new_derive_key("veer/v2/node-auth-key");
    hasher.update(&ctx);
    *hasher.finalize().as_bytes()
}

const MAX_NODE_KEY_CACHE: usize = 4096;

/// Per-node derived BLAKE3 key cache (P0-6): avoids re-deriving keys on every probe/LSA packet.
/// Only inserts entries after MAC verification succeeds and enforces a hard upper bound.
#[derive(Debug, Default)]
pub struct NodeKeyCache {
    keys: std::collections::BTreeMap<NodeId, [u8; 32]>,
}

impl NodeKeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn peek_or_derive(&self, root_psk: &[u8; 32], node_id: NodeId) -> ([u8; 32], bool) {
        if let Some(&k) = self.keys.get(&node_id) {
            return (k, true);
        }
        (derive_node_key(root_psk, node_id), false)
    }

    pub fn insert_verified(&mut self, node_id: NodeId, key: [u8; 32]) {
        if self.keys.len() < MAX_NODE_KEY_CACHE {
            self.keys.insert(node_id, key);
        }
    }

    pub fn get_or_derive(&mut self, root_psk: &[u8; 32], node_id: NodeId) -> [u8; 32] {
        let (k, cached) = self.peek_or_derive(root_psk, node_id);
        if !cached {
            self.insert_verified(node_id, k);
        }
        k
    }
}

/// Segmented keyed BLAKE3 verifier skipping `buf[1]` (TTL byte) with zero heap allocation (P0-6).
fn verify_lsa_tag(key: &[u8; 32], body: &[u8], actual_tag: &[u8]) -> Result<(), WireError> {
    if actual_tag.len() != AUTH_TAG_LEN || body.len() < 2 {
        return Err(WireError::TooShort);
    }
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&body[..1]);
    hasher.update(&[0u8]);
    hasher.update(&body[2..]);
    let expected = hasher.finalize();
    let exp = &expected.as_bytes()[..AUTH_TAG_LEN];
    let mut diff = 0u8;
    for i in 0..AUTH_TAG_LEN {
        diff |= exp[i] ^ actual_tag[i];
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(WireError::BadAuth)
    }
}

fn compute_tag(key: &[u8; 32], body: &[u8]) -> [u8; AUTH_TAG_LEN] {
    let hash = blake3::keyed_hash(key, body);
    let mut tag = [0u8; AUTH_TAG_LEN];
    tag.copy_from_slice(&hash.as_bytes()[..AUTH_TAG_LEN]);
    tag
}

/// Constant-time comparison using `blake3::Hash` partial tag verification.
fn verify_tag(key: &[u8; 32], body: &[u8], actual_tag: &[u8]) -> Result<(), WireError> {
    if actual_tag.len() != AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let expected = blake3::keyed_hash(key, body);
    let exp = &expected.as_bytes()[..AUTH_TAG_LEN];
    let mut diff = 0u8;
    for i in 0..AUTH_TAG_LEN {
        diff |= exp[i] ^ actual_tag[i];
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(WireError::BadAuth)
    }
}

/// Fixed 72-byte v2 probe packet with monotonic 64-bit `boot_epoch` and echo fields
/// for independent 4-timestamp RTT closure checking (Mythos Stage 1 C2/C3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePacket {
    pub flags: u8,
    pub src: NodeId,
    pub dst: NodeId,
    /// Sender's currently committed outbound active transport ID (`buf[6]`; 0 = legacy/primary).
    pub active_tx_id: u8,
    /// Transport ID carrying this probe packet (`buf[7]`; 0 = legacy/primary).
    pub probe_tx_id: u8,
    pub boot_epoch: u64,
    pub seq: u64,
    pub tx_mono_raw_ns: i64,
    /// Echoed latest probe from `dst` back to `dst` (enables independent 4-timestamp RTT).
    pub echo_peer_epoch: u64,
    pub echo_seq: u64,
    /// Dwell time spent at `src` before echoing `echo_seq` (ns, in `src` monotonic domain).
    pub echo_dwell_ns: u64,
}

/// H17 (`v0.6.0`): `ProbePacket.flags` bit 0 requesting the peer to pin its adaptive probe
/// ladder back to `k = 0` immediately because our local incoming direction saw excursion/loss/down.
pub const PROBE_FLAG_PIN_REQ: u8 = 1 << 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtuProbePacket {
    pub is_ack: bool,
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
    pub probe_size: u16,
    /// When `is_ack=true`, echoes the requester's epoch & seq for strict in-flight matching.
    pub echo_epoch: u64,
}

/// Directed incoming edge observation advertised by `origin` (receiver of `peer_id -> origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeLsaEntry {
    pub peer_id: NodeId,
    pub flags: u16, // bit 0 = link_down (BFD-like fast loss), bit 1 = mtu_verified
    pub peer_epoch: u64,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
    pub jitter_us: u32,
    pub loss_long_ppm: u32,
    pub loss_short_ppm: u32,
    pub capacity_mbps_x10: u16,
    pub residual_mbps_x10: u16,
    pub effective_mtu: u16,
    /// Reserved u16 (`o+54..o+56`) repurposed as `EdgeAttr` generation binding (0 = v0.1 / unsupported).
    pub attr_gen16: u16,
    /// Independent 4-timestamp RTT measured locally in microseconds (0 = unavailable).
    pub indep_rtt_us: u32,
}

pub const LSA_FLAG_LINK_DOWN: u16 = 1 << 0;
pub const LSA_FLAG_MTU_VERIFIED: u16 = 1 << 1;
/// P0-1: Set ONLY on admin/carrier interface down (bidirectional failure guaranteed);
/// never set on unidirectional probe silence.
pub const LSA_FLAG_IFACE_DOWN: u16 = 1 << 2;

/// Capability bitmask carried in `EdgeLsa` header reserved byte `buf[7]` (0 in v0.1.0).
pub const LSA_CAP_FLEX_ALGO: u8 = 1 << 0;
pub const LSA_CAP_WG_NAT: u8 = 1 << 1;
pub const LSA_CAP_MULTI_TRANSPORT: u8 = 1 << 2;
/// Bit 3 (`O5`, v0.6.0): node has valid identity + registry and is ready for E3 `veer/v3` upgrade.
pub const LSA_CAP_V3_READY: u8 = 1 << 3;

/// Per-transport status flags carried in `EdgeTransportMetric.flags` (MsgType 9).
pub const EDGE_TX_FLAG_DOWN: u16 = 1 << 0;
pub const EDGE_TX_FLAG_MTU_VERIFIED: u16 = 1 << 1;
pub const EDGE_TX_FLAG_IS_REF: u16 = 1 << 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeLsaPacket {
    pub origin: NodeId,
    /// Hop TTL (excluded from origin authentication tag so relays cannot forge origin data!).
    pub ttl: u8,
    pub boot_epoch: u64,
    pub lsa_seq: u64,
    /// P2-3: Optional fragmentation metadata stored in reserved header bytes `buf[5]`/`buf[6]`.
    /// `frag_cnt == 0` or `1` is byte-for-byte compatible with legacy unfragmented v2 LSAs.
    pub frag_idx: u8,
    pub frag_cnt: u8,
    /// Capability bitmask stored in header byte `buf[7]` (0 in v0.1.0; covered by BLAKE3 MAC).
    pub caps: u8,
    pub entries: Vec<EdgeLsaEntry>,
}

/// Stage 6A compact Flex-Algo advertisement (RFC 9350 semantics, MsgType 5).
/// Floods only `(algo, participating, priority, fad_digest)` so full FADs stay in static config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexAlgoPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u64,
    pub algo: u8,
    pub participating: bool,
    pub priority: u8,
    pub fad_digest: [u8; 16],
}

/// Stage 6B owner-originated directed edge attribute entry (MsgType 8).
/// Originated by the sender (tail) of `origin -> peer_id` per RFC 9350 ASLA semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeAttrEntry {
    pub peer_id: NodeId,
    pub attr_gen16: u16,
    pub affinity_bits: u32,
    pub quantized_delay_us: i32,
    pub srlg_ids: Vec<u32>,
}

/// Stage 6B owner-originated directed edge attribute packet (MsgType 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeAttrPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u64,
    pub entries: Vec<EdgeAttrEntry>,
}

/// WireGuard Endpoint observation emitted by a `static-public` reflector (MsgType 6).
/// Uses reflector-local `handshake_age_s` (never cross-node wall-clock timestamps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointObservePacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub target_node: NodeId,
    pub boot_epoch: u64,
    pub seq: u64,
    pub observed_ip: std::net::IpAddr,
    pub observed_port: u16,
    pub handshake_age_s: u16,
    pub pubkey_hash: [u8; 16],
    pub reflector_ip_hash: [u8; 12],
}

/// WireGuard Simultaneous-Open punch coordination packet (MsgType 7).
/// Uses local `window_ms` duration (never cross-node absolute timestamps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchCoordPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub dst_node: NodeId,
    pub boot_epoch: u64,
    pub seq: u64,
    pub punch_id: u64,
    pub initiator_ip: std::net::IpAddr,
    pub initiator_port: u16,
    pub window_ms: u16,
    pub initiator_pubkey_hash: [u8; 16],
    pub target_pubkey_hash: [u8; 16],
}

/// Per-transport measurement summary for one incoming edge `peer_id -> origin` (MsgType 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeTransportMetric {
    pub tx_id: u8,
    pub flags: u16,
    /// Exact clock-free smoothed delta `(r_ab^tx - r_ab^ref)` in nanoseconds.
    pub delta_ns_vs_ref: i64,
    pub jitter_us: u32,
    pub loss_short_ppm: u32,
    pub loss_long_ppm: u32,
    pub effective_mtu: u16,
}

/// Incoming-edge multi-transport summary entry originated by receiver `origin` (MsgType 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeTransportEntry {
    pub peer_id: NodeId,
    /// Sender's latest echoed active outbound transport ID (`0..=4`).
    pub active_tx_echo: u8,
    pub transports: Vec<EdgeTransportMetric>,
}

/// Receiver-originated Multi-Transport summary packet (MsgType 9, capability-gated by `LSA_CAP_MULTI_TRANSPORT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeTransportPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u64,
    pub entries: Vec<EdgeTransportEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Probe(ProbePacket),
    MtuProbe(MtuProbePacket),
    EdgeLsa(EdgeLsaPacket),
    FlexAlgo(FlexAlgoPacket),
    EndpointObserve(EndpointObservePacket),
    PunchCoord(PunchCoordPacket),
    EdgeAttr(EdgeAttrPacket),
    EdgeTransport(EdgeTransportPacket),
}

pub fn encode_probe(
    pkt: &ProbePacket,
    root_psk: &[u8; 32],
) -> Result<[u8; PROBE_PACKET_LEN], WireError> {
    let key = derive_node_key(root_psk, pkt.src);
    encode_probe_with_key(pkt, &key)
}

pub fn encode_probe_with_key(
    pkt: &ProbePacket,
    key: &[u8; 32],
) -> Result<[u8; PROBE_PACKET_LEN], WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    let mut buf = [0u8; PROBE_PACKET_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::Probe as u8);
    buf[1] = pkt.flags;
    buf[2..4].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[6] = pkt.active_tx_id;
    buf[7] = pkt.probe_tx_id;
    buf[8..16].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[24..32].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    buf[32..40].copy_from_slice(&pkt.echo_peer_epoch.to_be_bytes());
    buf[40..48].copy_from_slice(&pkt.echo_seq.to_be_bytes());
    buf[48..56].copy_from_slice(&pkt.echo_dwell_ns.to_be_bytes());
    let tag = compute_tag(key, &buf[..56]);
    buf[56..72].copy_from_slice(&tag);
    Ok(buf)
}

pub fn encode_mtu_probe(pkt: &MtuProbePacket, root_psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    let key = derive_node_key(root_psk, pkt.src);
    let header_len = 28;
    let total = if pkt.is_ack {
        header_len + AUTH_TAG_LEN
    } else {
        (pkt.probe_size as usize).clamp(header_len + AUTH_TAG_LEN, 9000)
    };
    let mut buf = vec![0u8; total];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::MtuProbe as u8);
    buf[1] = u8::from(pkt.is_ack);
    buf[2..4].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[6..8].copy_from_slice(&pkt.probe_size.to_be_bytes());
    buf[8..16].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[16..20].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[20..28].copy_from_slice(&pkt.echo_epoch.to_be_bytes());
    let tag = compute_tag(&key, &buf[..total - AUTH_TAG_LEN]);
    buf[total - AUTH_TAG_LEN..].copy_from_slice(&tag);
    Ok(buf)
}

/// Encodes an EdgeLSA where the origin authentication tag covers bytes `[0, 2..body_len]`
/// — explicitly EXCLUDING `ttl` (`buf[1]`) so relays can decrement TTL without possessing
/// the origin node's derived key.
pub fn encode_edge_lsa(lsa: &EdgeLsaPacket, root_psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, lsa.origin);
    encode_edge_lsa_with_key(lsa, &key)
}

pub fn encode_edge_lsa_with_key(lsa: &EdgeLsaPacket, key: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    if lsa.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if lsa.lsa_seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if lsa.entries.len() > MAX_LSA_ENTRIES {
        return Err(WireError::TooManyEntries(lsa.entries.len()));
    }
    encode_edge_lsa_full(lsa, key)
}

/// P2-3: Encodes arbitrarily many LSA entries into <= 16-entry wire fragments sharing `(boot_epoch, lsa_seq)`.
pub fn encode_edge_lsa_fragments(
    origin: NodeId,
    ttl: u8,
    boot_epoch: u64,
    lsa_seq: u64,
    entries: &[EdgeLsaEntry],
    key: &[u8; 32],
) -> Result<Vec<Vec<u8>>, WireError> {
    encode_edge_lsa_fragments_with_caps(origin, ttl, boot_epoch, lsa_seq, 0, entries, key)
}

/// Encodes fragmented EdgeLSAs with explicit capability bitmask in header byte `buf[7]`.
pub fn encode_edge_lsa_fragments_with_caps(
    origin: NodeId,
    ttl: u8,
    boot_epoch: u64,
    lsa_seq: u64,
    caps: u8,
    entries: &[EdgeLsaEntry],
    key: &[u8; 32],
) -> Result<Vec<Vec<u8>>, WireError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let chunks: Vec<&[EdgeLsaEntry]> = entries.chunks(MAX_LSA_ENTRIES).collect();
    if chunks.len() > u8::MAX as usize {
        return Err(WireError::TooManyEntries(entries.len()));
    }
    let frag_cnt = chunks.len() as u8;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let pkt = EdgeLsaPacket {
            origin,
            ttl,
            boot_epoch,
            lsa_seq,
            frag_idx: if frag_cnt == 1 { 0 } else { idx as u8 },
            frag_cnt: if frag_cnt == 1 { 0 } else { frag_cnt },
            caps,
            entries: chunk.to_vec(),
        };
        out.push(encode_edge_lsa_with_key(&pkt, key)?);
    }
    Ok(out)
}

fn encode_edge_lsa_full(lsa: &EdgeLsaPacket, key: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let body_len = LSA_HEADER_LEN + lsa.entries.len() * LSA_ENTRY_LEN;
    let mut buf = vec![0u8; body_len + AUTH_TAG_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::EdgeLsa as u8);
    buf[1] = lsa.ttl;
    buf[2..4].copy_from_slice(&lsa.origin.get().to_be_bytes());
    buf[4] = lsa.entries.len() as u8;
    buf[5] = lsa.frag_idx;
    buf[6] = lsa.frag_cnt;
    buf[7] = lsa.caps;
    buf[8..16].copy_from_slice(&lsa.boot_epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&lsa.lsa_seq.to_be_bytes());

    for (i, e) in lsa.entries.iter().enumerate() {
        let o = LSA_HEADER_LEN + i * LSA_ENTRY_LEN;
        buf[o..o + 2].copy_from_slice(&e.peer_id.get().to_be_bytes());
        buf[o + 2..o + 4].copy_from_slice(&e.flags.to_be_bytes());
        buf[o + 4..o + 12].copy_from_slice(&e.peer_epoch.to_be_bytes());
        buf[o + 12..o + 20].copy_from_slice(&e.raw_offset_ns.to_be_bytes());
        buf[o + 20..o + 28].copy_from_slice(&e.baseline_offset_ns.to_be_bytes());
        buf[o + 28..o + 36].copy_from_slice(&e.p95_offset_ns.to_be_bytes());
        buf[o + 36..o + 40].copy_from_slice(&e.jitter_us.to_be_bytes());
        buf[o + 40..o + 44].copy_from_slice(&e.loss_long_ppm.to_be_bytes());
        buf[o + 44..o + 48].copy_from_slice(&e.loss_short_ppm.to_be_bytes());
        buf[o + 48..o + 50].copy_from_slice(&e.capacity_mbps_x10.to_be_bytes());
        buf[o + 50..o + 52].copy_from_slice(&e.residual_mbps_x10.to_be_bytes());
        buf[o + 52..o + 54].copy_from_slice(&e.effective_mtu.to_be_bytes());
        buf[o + 54..o + 56].copy_from_slice(&e.attr_gen16.to_be_bytes());
        buf[o + 56..o + 60].copy_from_slice(&e.indep_rtt_us.to_be_bytes());
    }

    // Authenticate everything except ttl (buf[1]).
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf[body_len..].copy_from_slice(&tag);
    Ok(buf)
}

/// Decrements TTL on an already-encoded EdgeLSA without touching the origin MAC.
pub fn decrement_lsa_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() < LSA_HEADER_LEN + AUTH_TAG_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::EdgeLsa as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

/// Decrements TTL on an already-encoded FlexAlgo (MsgType 5) packet without touching the origin MAC.
pub fn decrement_flex_algo_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() != FLEX_ALGO_PACKET_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::FlexAlgo as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

/// Decrements TTL on an already-encoded EndpointObserve (MsgType 6) packet without touching MAC.
pub fn decrement_endpoint_observe_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() != ENDPOINT_OBSERVE_PACKET_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::EndpointObserve as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

/// Decrements TTL on an already-encoded PunchCoord (MsgType 7) packet without touching MAC.
pub fn decrement_punch_coord_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() != PUNCH_COORD_PACKET_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::PunchCoord as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

fn encode_ip16(ip: std::net::IpAddr) -> (u8, [u8; 16]) {
    let mut out = [0u8; 16];
    match ip {
        std::net::IpAddr::V4(v4) => {
            out[0..4].copy_from_slice(&v4.octets());
            (4, out)
        }
        std::net::IpAddr::V6(v6) => {
            out.copy_from_slice(&v6.octets());
            (6, out)
        }
    }
}

fn decode_ip16(fam: u8, bytes: &[u8]) -> Result<std::net::IpAddr, WireError> {
    match fam {
        4 => Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        6 => {
            let arr: [u8; 16] = bytes[0..16].try_into().map_err(|_| WireError::BadLength)?;
            Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::from(arr)))
        }
        _ => Err(WireError::BadLength),
    }
}

pub fn encode_endpoint_observe(
    pkt: &EndpointObservePacket,
    root_psk: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, pkt.origin);
    encode_endpoint_observe_with_key(pkt, &key)
}

pub fn encode_endpoint_observe_with_key(
    pkt: &EndpointObservePacket,
    key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if pkt.ttl == 0 || pkt.ttl > 16 || pkt.observed_port == 0 || pkt.target_node == pkt.origin {
        return Err(WireError::BadLength);
    }
    let body_len = ENDPOINT_OBSERVE_PACKET_LEN - AUTH_TAG_LEN; // 72
    let (fam, ip_b) = encode_ip16(pkt.observed_ip);
    let mut buf = vec![0u8; ENDPOINT_OBSERVE_PACKET_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::EndpointObserve as u8);
    buf[1] = pkt.ttl;
    buf[2..4].copy_from_slice(&pkt.origin.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.target_node.get().to_be_bytes());
    buf[6] = fam;
    buf[7] = 0;
    buf[8..16].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[24..40].copy_from_slice(&ip_b);
    buf[40..42].copy_from_slice(&pkt.observed_port.to_be_bytes());
    buf[42..44].copy_from_slice(&pkt.handshake_age_s.to_be_bytes());
    buf[44..60].copy_from_slice(&pkt.pubkey_hash);
    buf[60..72].copy_from_slice(&pkt.reflector_ip_hash);
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf[body_len..].copy_from_slice(&tag);
    Ok(buf)
}

pub fn encode_punch_coord(
    pkt: &PunchCoordPacket,
    root_psk: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, pkt.origin);
    encode_punch_coord_with_key(pkt, &key)
}

pub fn encode_punch_coord_with_key(
    pkt: &PunchCoordPacket,
    key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if pkt.ttl == 0 || pkt.ttl > 16 || pkt.initiator_port == 0 || pkt.dst_node == pkt.origin {
        return Err(WireError::BadLength);
    }
    let body_len = PUNCH_COORD_PACKET_LEN - AUTH_TAG_LEN; // 84
    let (fam, ip_b) = encode_ip16(pkt.initiator_ip);
    let mut buf = vec![0u8; PUNCH_COORD_PACKET_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::PunchCoord as u8);
    buf[1] = pkt.ttl;
    buf[2..4].copy_from_slice(&pkt.origin.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.dst_node.get().to_be_bytes());
    buf[6] = fam;
    buf[7] = 0;
    buf[8..16].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[24..32].copy_from_slice(&pkt.punch_id.to_be_bytes());
    buf[32..48].copy_from_slice(&ip_b);
    buf[48..50].copy_from_slice(&pkt.initiator_port.to_be_bytes());
    buf[50..52].copy_from_slice(&pkt.window_ms.to_be_bytes());
    buf[52..68].copy_from_slice(&pkt.initiator_pubkey_hash);
    buf[68..84].copy_from_slice(&pkt.target_pubkey_hash);
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf[body_len..].copy_from_slice(&tag);
    Ok(buf)
}

/// Decrements TTL on an already-encoded EdgeAttr (MsgType 8) packet without touching the origin MAC.
pub fn decrement_edge_attr_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() < EDGE_ATTR_HEADER_LEN + AUTH_TAG_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::EdgeAttr as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

pub fn encode_edge_attr(pkt: &EdgeAttrPacket, root_psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, pkt.origin);
    encode_edge_attr_with_key(pkt, &key)
}

pub fn encode_edge_attr_with_key(
    pkt: &EdgeAttrPacket,
    key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if pkt.ttl == 0 || pkt.ttl > 16 {
        return Err(WireError::BadLength);
    }
    if pkt.entries.len() > MAX_EDGE_ATTR_ENTRIES {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    for e in &pkt.entries {
        if e.peer_id == pkt.origin {
            return Err(WireError::BadNodeId(
                "self-loop entry in EdgeAttr".to_string(),
            ));
        }
        if e.srlg_ids.len() > MAX_SRLG_PER_EDGE {
            return Err(WireError::TooManyEntries(e.srlg_ids.len()));
        }
    }
    let body_len = EDGE_ATTR_HEADER_LEN
        + pkt
            .entries
            .iter()
            .map(|e| 16 + e.srlg_ids.len() * 4)
            .sum::<usize>();
    let mut buf = Vec::with_capacity(body_len + AUTH_TAG_LEN);
    buf.push((PROTOCOL_VERSION << 4) | (MsgType::EdgeAttr as u8));
    buf.push(pkt.ttl);
    buf.extend_from_slice(&pkt.origin.get().to_be_bytes());
    buf.push(pkt.entries.len() as u8);
    buf.extend_from_slice(&[0u8; 3]);
    buf.extend_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf.extend_from_slice(&pkt.seq.to_be_bytes());
    for e in &pkt.entries {
        buf.extend_from_slice(&e.peer_id.get().to_be_bytes());
        buf.extend_from_slice(&e.attr_gen16.to_be_bytes());
        buf.extend_from_slice(&e.affinity_bits.to_be_bytes());
        buf.extend_from_slice(&e.quantized_delay_us.to_be_bytes());
        buf.push(e.srlg_ids.len() as u8);
        buf.extend_from_slice(&[0u8; 3]);
        for &s in &e.srlg_ids {
            buf.extend_from_slice(&s.to_be_bytes());
        }
    }
    debug_assert_eq!(buf.len(), body_len);
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf.extend_from_slice(&tag);
    Ok(buf)
}

/// Decrements TTL on an already-encoded EdgeTransport (MsgType 9) packet without touching the origin MAC.
pub fn decrement_edge_transport_ttl_in_place(buf: &mut [u8]) -> Option<u8> {
    if buf.len() < EDGE_TRANSPORT_HEADER_LEN + AUTH_TAG_LEN {
        return None;
    }
    if (buf[0] >> 4) != PROTOCOL_VERSION || (buf[0] & 0x0f) != (MsgType::EdgeTransport as u8) {
        return None;
    }
    if buf[1] <= 1 {
        return None;
    }
    buf[1] -= 1;
    Some(buf[1])
}

pub fn encode_edge_transport(
    pkt: &EdgeTransportPacket,
    root_psk: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, pkt.origin);
    encode_edge_transport_with_key(pkt, &key)
}

pub fn encode_edge_transport_with_key(
    pkt: &EdgeTransportPacket,
    key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if pkt.ttl == 0 || pkt.ttl > 16 {
        return Err(WireError::BadLength);
    }
    if pkt.entries.len() > MAX_EDGE_TRANSPORT_ENTRIES {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    for e in &pkt.entries {
        if e.peer_id == pkt.origin {
            return Err(WireError::BadNodeId(
                "self-loop entry in EdgeTransport".to_string(),
            ));
        }
        if e.active_tx_echo > crate::types::MAX_TRANSPORT_ID {
            return Err(WireError::BadLength);
        }
        if e.transports.is_empty() || e.transports.len() > crate::types::MAX_TRANSPORTS_PER_ADJ {
            return Err(WireError::TooManyEntries(e.transports.len()));
        }
        for m in &e.transports {
            if !(crate::types::PRIMARY_TRANSPORT_ID..=crate::types::MAX_TRANSPORT_ID)
                .contains(&m.tx_id)
            {
                return Err(WireError::BadLength);
            }
        }
    }
    let body_len = EDGE_TRANSPORT_HEADER_LEN
        + pkt
            .entries
            .iter()
            .map(|e| 4 + e.transports.len() * EDGE_TRANSPORT_METRIC_LEN)
            .sum::<usize>();
    let mut buf = Vec::with_capacity(body_len + AUTH_TAG_LEN);
    buf.push((PROTOCOL_VERSION << 4) | (MsgType::EdgeTransport as u8));
    buf.push(pkt.ttl);
    buf.extend_from_slice(&pkt.origin.get().to_be_bytes());
    buf.push(pkt.entries.len() as u8);
    buf.extend_from_slice(&[0u8; 3]);
    buf.extend_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf.extend_from_slice(&pkt.seq.to_be_bytes());
    for e in &pkt.entries {
        buf.extend_from_slice(&e.peer_id.get().to_be_bytes());
        buf.push(e.active_tx_echo);
        buf.push(e.transports.len() as u8);
        for m in &e.transports {
            buf.push(m.tx_id);
            buf.push(0);
            buf.extend_from_slice(&m.flags.to_be_bytes());
            buf.extend_from_slice(&m.delta_ns_vs_ref.to_be_bytes());
            buf.extend_from_slice(&m.jitter_us.to_be_bytes());
            buf.extend_from_slice(&m.loss_short_ppm.to_be_bytes());
            buf.extend_from_slice(&m.loss_long_ppm.to_be_bytes());
            buf.extend_from_slice(&m.effective_mtu.to_be_bytes());
            buf.extend_from_slice(&[0u8; 2]);
        }
    }
    debug_assert_eq!(buf.len(), body_len);
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf.extend_from_slice(&tag);
    Ok(buf)
}

pub fn encode_flex_algo(pkt: &FlexAlgoPacket, root_psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let key = derive_node_key(root_psk, pkt.origin);
    encode_flex_algo_with_key(pkt, &key)
}

pub fn encode_flex_algo_with_key(
    pkt: &FlexAlgoPacket,
    key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if pkt.seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if pkt.ttl == 0 || pkt.ttl > 16 {
        return Err(WireError::BadLength);
    }
    let body_len = FLEX_ALGO_PACKET_LEN - AUTH_TAG_LEN; // 44
    let mut buf = vec![0u8; FLEX_ALGO_PACKET_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::FlexAlgo as u8);
    buf[1] = pkt.ttl;
    buf[2..4].copy_from_slice(&pkt.origin.get().to_be_bytes());
    buf[4] = pkt.algo;
    buf[5] = u8::from(pkt.participating);
    buf[6] = pkt.priority;
    buf[7] = 0;
    buf[8..16].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[24..40].copy_from_slice(&pkt.fad_digest);
    // Authenticate everything except ttl (buf[1]).
    let saved_ttl = buf[1];
    buf[1] = 0;
    let tag = compute_tag(key, &buf[..body_len]);
    buf[1] = saved_ttl;
    buf[body_len..].copy_from_slice(&tag);
    Ok(buf)
}

pub fn decode_packet(buf: &[u8], root_psk: &[u8; 32]) -> Result<Packet, WireError> {
    let mut cache = NodeKeyCache::new();
    decode_packet_with_cache(buf, root_psk, &mut cache)
}

pub fn decode_packet_with_cache(
    buf: &[u8],
    root_psk: &[u8; 32],
    cache: &mut NodeKeyCache,
) -> Result<Packet, WireError> {
    if buf.len() < 16 + AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let ver = buf[0] >> 4;
    if ver != PROTOCOL_VERSION {
        return Err(WireError::BadVersion(ver));
    }
    let mtype = MsgType::from_u8(buf[0] & 0x0f).ok_or(WireError::UnknownType(buf[0] & 0x0f))?;

    // Check lengths BEFORE computing BLAKE3 (prevents wasting CPU on junk packets).
    match mtype {
        MsgType::Probe => {
            if buf.len() != PROBE_PACKET_LEN {
                return Err(WireError::BadLength);
            }
            let src =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let (key, cached) = cache.peek_or_derive(root_psk, src);
            verify_tag(&key, &buf[..56], &buf[56..72])?;
            if !cached {
                cache.insert_verified(src, key);
            }
            let dst =
                NodeId::new(u16::from_be_bytes([buf[4], buf[5]])).map_err(WireError::BadNodeId)?;
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            Ok(Packet::Probe(ProbePacket {
                flags: buf[1],
                src,
                dst,
                active_tx_id: buf[6],
                probe_tx_id: buf[7],
                boot_epoch,
                seq,
                tx_mono_raw_ns: i64::from_be_bytes(buf[24..32].try_into().unwrap()),
                echo_peer_epoch: u64::from_be_bytes(buf[32..40].try_into().unwrap()),
                echo_seq: u64::from_be_bytes(buf[40..48].try_into().unwrap()),
                echo_dwell_ns: u64::from_be_bytes(buf[48..56].try_into().unwrap()),
            }))
        }
        MsgType::MtuProbe => {
            let header_len = 28;
            if buf.len() < header_len + AUTH_TAG_LEN || buf.len() > 9000 {
                return Err(WireError::BadLength);
            }
            let src =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let (key, cached) = cache.peek_or_derive(root_psk, src);
            let body_len = buf.len() - AUTH_TAG_LEN;
            verify_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(src, key);
            }
            let dst =
                NodeId::new(u16::from_be_bytes([buf[4], buf[5]])).map_err(WireError::BadNodeId)?;
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            Ok(Packet::MtuProbe(MtuProbePacket {
                is_ack: buf[1] != 0,
                src,
                dst,
                probe_size: u16::from_be_bytes([buf[6], buf[7]]),
                boot_epoch,
                seq: u32::from_be_bytes(buf[16..20].try_into().unwrap()),
                echo_epoch: u64::from_be_bytes(buf[20..28].try_into().unwrap()),
            }))
        }
        MsgType::EdgeLsa => {
            if buf.len() < LSA_HEADER_LEN + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            let count = buf[4] as usize;
            if count > MAX_LSA_ENTRIES {
                return Err(WireError::TooManyEntries(count));
            }
            let frag_idx = buf[5];
            let frag_cnt = buf[6];
            if frag_cnt > 1 && frag_idx >= frag_cnt {
                return Err(WireError::BadLength);
            }
            let body_len = LSA_HEADER_LEN + count * LSA_ENTRY_LEN;
            if buf.len() != body_len + AUTH_TAG_LEN {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            // Zero-alloc segmented verification skipping ttl byte (buf[1]).
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }

            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let lsa_seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if lsa_seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let o = LSA_HEADER_LEN + i * LSA_ENTRY_LEN;
                let peer_id = NodeId::new(u16::from_be_bytes([buf[o], buf[o + 1]]))
                    .map_err(WireError::BadNodeId)?;
                if peer_id == origin {
                    return Err(WireError::BadNodeId("self-loop entry in LSA".to_string()));
                }
                entries.push(EdgeLsaEntry {
                    peer_id,
                    flags: u16::from_be_bytes([buf[o + 2], buf[o + 3]]),
                    peer_epoch: u64::from_be_bytes(buf[o + 4..o + 12].try_into().unwrap()),
                    raw_offset_ns: i64::from_be_bytes(buf[o + 12..o + 20].try_into().unwrap()),
                    baseline_offset_ns: i64::from_be_bytes(buf[o + 20..o + 28].try_into().unwrap()),
                    p95_offset_ns: i64::from_be_bytes(buf[o + 28..o + 36].try_into().unwrap()),
                    jitter_us: u32::from_be_bytes(buf[o + 36..o + 40].try_into().unwrap()),
                    loss_long_ppm: u32::from_be_bytes(buf[o + 40..o + 44].try_into().unwrap()),
                    loss_short_ppm: u32::from_be_bytes(buf[o + 44..o + 48].try_into().unwrap()),
                    capacity_mbps_x10: u16::from_be_bytes([buf[o + 48], buf[o + 49]]),
                    residual_mbps_x10: u16::from_be_bytes([buf[o + 50], buf[o + 51]]),
                    effective_mtu: u16::from_be_bytes([buf[o + 52], buf[o + 53]]),
                    attr_gen16: u16::from_be_bytes([buf[o + 54], buf[o + 55]]),
                    indep_rtt_us: u32::from_be_bytes(buf[o + 56..o + 60].try_into().unwrap()),
                });
            }
            Ok(Packet::EdgeLsa(EdgeLsaPacket {
                origin,
                ttl,
                boot_epoch,
                lsa_seq,
                frag_idx,
                frag_cnt,
                caps: buf[7],
                entries,
            }))
        }
        MsgType::FlexAlgo => {
            if buf.len() != FLEX_ALGO_PACKET_LEN {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            let body_len = FLEX_ALGO_PACKET_LEN - AUTH_TAG_LEN;
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let mut fad_digest = [0u8; 16];
            fad_digest.copy_from_slice(&buf[24..40]);
            Ok(Packet::FlexAlgo(FlexAlgoPacket {
                origin,
                ttl,
                boot_epoch,
                seq,
                algo: buf[4],
                participating: buf[5] != 0,
                priority: buf[6],
                fad_digest,
            }))
        }
        MsgType::EndpointObserve => {
            if buf.len() != ENDPOINT_OBSERVE_PACKET_LEN {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let target_node =
                NodeId::new(u16::from_be_bytes([buf[4], buf[5]])).map_err(WireError::BadNodeId)?;
            if target_node == origin {
                return Err(WireError::BadLength);
            }
            let body_len = ENDPOINT_OBSERVE_PACKET_LEN - AUTH_TAG_LEN;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let observed_ip = decode_ip16(buf[6], &buf[24..40])?;
            let observed_port = u16::from_be_bytes([buf[40], buf[41]]);
            if observed_port == 0 {
                return Err(WireError::BadLength);
            }
            let handshake_age_s = u16::from_be_bytes([buf[42], buf[43]]);
            let mut pubkey_hash = [0u8; 16];
            pubkey_hash.copy_from_slice(&buf[44..60]);
            let mut reflector_ip_hash = [0u8; 12];
            reflector_ip_hash.copy_from_slice(&buf[60..72]);
            Ok(Packet::EndpointObserve(EndpointObservePacket {
                origin,
                ttl,
                target_node,
                boot_epoch,
                seq,
                observed_ip,
                observed_port,
                handshake_age_s,
                pubkey_hash,
                reflector_ip_hash,
            }))
        }
        MsgType::PunchCoord => {
            if buf.len() != PUNCH_COORD_PACKET_LEN {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let dst_node =
                NodeId::new(u16::from_be_bytes([buf[4], buf[5]])).map_err(WireError::BadNodeId)?;
            if dst_node == origin {
                return Err(WireError::BadLength);
            }
            let body_len = PUNCH_COORD_PACKET_LEN - AUTH_TAG_LEN;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let punch_id = u64::from_be_bytes(buf[24..32].try_into().unwrap());
            let initiator_ip = decode_ip16(buf[6], &buf[32..48])?;
            let initiator_port = u16::from_be_bytes([buf[48], buf[49]]);
            if initiator_port == 0 {
                return Err(WireError::BadLength);
            }
            let window_ms = u16::from_be_bytes([buf[50], buf[51]]);
            let mut initiator_pubkey_hash = [0u8; 16];
            initiator_pubkey_hash.copy_from_slice(&buf[52..68]);
            let mut target_pubkey_hash = [0u8; 16];
            target_pubkey_hash.copy_from_slice(&buf[68..84]);
            Ok(Packet::PunchCoord(PunchCoordPacket {
                origin,
                ttl,
                dst_node,
                boot_epoch,
                seq,
                punch_id,
                initiator_ip,
                initiator_port,
                window_ms,
                initiator_pubkey_hash,
                target_pubkey_hash,
            }))
        }
        MsgType::EdgeAttr => {
            let max_edge_attr_len = EDGE_ATTR_HEADER_LEN
                + MAX_EDGE_ATTR_ENTRIES * (16 + MAX_SRLG_PER_EDGE * 4)
                + AUTH_TAG_LEN;
            if buf.len() < EDGE_ATTR_HEADER_LEN + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            if buf.len() > max_edge_attr_len {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let count = buf[4] as usize;
            if count > MAX_EDGE_ATTR_ENTRIES {
                return Err(WireError::TooManyEntries(count));
            }
            let body_len = buf.len() - AUTH_TAG_LEN;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let mut off = EDGE_ATTR_HEADER_LEN;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                if off + 16 > body_len {
                    return Err(WireError::BadLength);
                }
                let peer_id = NodeId::new(u16::from_be_bytes([buf[off], buf[off + 1]]))
                    .map_err(WireError::BadNodeId)?;
                if peer_id == origin {
                    return Err(WireError::BadNodeId(
                        "self-loop entry in EdgeAttr".to_string(),
                    ));
                }
                let attr_gen16 = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
                let affinity_bits = u32::from_be_bytes(buf[off + 4..off + 8].try_into().unwrap());
                let quantized_delay_us =
                    i32::from_be_bytes(buf[off + 8..off + 12].try_into().unwrap());
                let srlg_cnt = buf[off + 12] as usize;
                if srlg_cnt > MAX_SRLG_PER_EDGE {
                    return Err(WireError::TooManyEntries(srlg_cnt));
                }
                off += 16;
                let srlg_bytes = srlg_cnt * 4;
                if off + srlg_bytes > body_len {
                    return Err(WireError::BadLength);
                }
                let mut srlg_ids = Vec::with_capacity(srlg_cnt);
                for i in 0..srlg_cnt {
                    let so = off + i * 4;
                    srlg_ids.push(u32::from_be_bytes(buf[so..so + 4].try_into().unwrap()));
                }
                off += srlg_bytes;
                entries.push(EdgeAttrEntry {
                    peer_id,
                    attr_gen16,
                    affinity_bits,
                    quantized_delay_us,
                    srlg_ids,
                });
            }
            if off != body_len {
                return Err(WireError::BadLength);
            }
            Ok(Packet::EdgeAttr(EdgeAttrPacket {
                origin,
                ttl,
                boot_epoch,
                seq,
                entries,
            }))
        }
        MsgType::EdgeTransport => {
            let max_len = EDGE_TRANSPORT_HEADER_LEN
                + MAX_EDGE_TRANSPORT_ENTRIES
                    * (4 + crate::types::MAX_TRANSPORTS_PER_ADJ * EDGE_TRANSPORT_METRIC_LEN)
                + AUTH_TAG_LEN;
            if buf.len() < EDGE_TRANSPORT_HEADER_LEN + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            if buf.len() > max_len {
                return Err(WireError::BadLength);
            }
            let ttl = buf[1];
            if ttl == 0 || ttl > 16 {
                return Err(WireError::BadLength);
            }
            let origin =
                NodeId::new(u16::from_be_bytes([buf[2], buf[3]])).map_err(WireError::BadNodeId)?;
            let count = buf[4] as usize;
            if count > MAX_EDGE_TRANSPORT_ENTRIES {
                return Err(WireError::TooManyEntries(count));
            }
            let body_len = buf.len() - AUTH_TAG_LEN;
            let (key, cached) = cache.peek_or_derive(root_psk, origin);
            verify_lsa_tag(&key, &buf[..body_len], &buf[body_len..])?;
            if !cached {
                cache.insert_verified(origin, key);
            }
            let boot_epoch = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let mut off = EDGE_TRANSPORT_HEADER_LEN;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                if off + 4 > body_len {
                    return Err(WireError::BadLength);
                }
                let peer_id = NodeId::new(u16::from_be_bytes([buf[off], buf[off + 1]]))
                    .map_err(WireError::BadNodeId)?;
                if peer_id == origin {
                    return Err(WireError::BadNodeId(
                        "self-loop entry in EdgeTransport".to_string(),
                    ));
                }
                let active_tx_echo = buf[off + 2];
                if active_tx_echo > crate::types::MAX_TRANSPORT_ID {
                    return Err(WireError::BadLength);
                }
                let tx_cnt = buf[off + 3] as usize;
                if tx_cnt == 0 || tx_cnt > crate::types::MAX_TRANSPORTS_PER_ADJ {
                    return Err(WireError::TooManyEntries(tx_cnt));
                }
                off += 4;
                if off + tx_cnt * EDGE_TRANSPORT_METRIC_LEN > body_len {
                    return Err(WireError::BadLength);
                }
                let mut transports = Vec::with_capacity(tx_cnt);
                let mut seen_tx_mask = 0u8;
                for _ in 0..tx_cnt {
                    let tx_id = buf[off];
                    if !(crate::types::PRIMARY_TRANSPORT_ID..=crate::types::MAX_TRANSPORT_ID)
                        .contains(&tx_id)
                    {
                        return Err(WireError::BadLength);
                    }
                    let bit = 1u8 << tx_id;
                    if (seen_tx_mask & bit) != 0 {
                        return Err(WireError::BadLength);
                    }
                    seen_tx_mask |= bit;
                    let flags = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
                    let delta_ns_vs_ref =
                        i64::from_be_bytes(buf[off + 4..off + 12].try_into().unwrap());
                    let jitter_us = u32::from_be_bytes(buf[off + 12..off + 16].try_into().unwrap());
                    let loss_short_ppm =
                        u32::from_be_bytes(buf[off + 16..off + 20].try_into().unwrap());
                    let loss_long_ppm =
                        u32::from_be_bytes(buf[off + 20..off + 24].try_into().unwrap());
                    if loss_short_ppm > 1_000_000 || loss_long_ppm > 1_000_000 {
                        return Err(WireError::BadLength);
                    }
                    let effective_mtu = u16::from_be_bytes([buf[off + 24], buf[off + 25]]);
                    off += EDGE_TRANSPORT_METRIC_LEN;
                    transports.push(EdgeTransportMetric {
                        tx_id,
                        flags,
                        delta_ns_vs_ref,
                        jitter_us,
                        loss_short_ppm,
                        loss_long_ppm,
                        effective_mtu,
                    });
                }
                entries.push(EdgeTransportEntry {
                    peer_id,
                    active_tx_echo,
                    transports,
                });
            }
            if off != body_len {
                return Err(WireError::BadLength);
            }
            Ok(Packet::EdgeTransport(EdgeTransportPacket {
                origin,
                ttl,
                boot_epoch,
                seq,
                entries,
            }))
        }
        MsgType::StructureLsa
        | MsgType::MetricLsa
        | MsgType::Csnp
        | MsgType::StructureAck
        | MsgType::DynFloodTopo => Err(WireError::UnknownType(mtype as u8)),
    }
}

/// Decodes an already-authenticated v2 payload body (without trailing 16 B v2 MAC) for `veer/v3`
/// legacy types `1, 3..=9`. Used exclusively after `wire_v3` signature/MAC verification succeeds.
pub(crate) fn decode_v2_body_unauthenticated(
    mtype: MsgType,
    body: &[u8],
) -> Result<Packet, WireError> {
    // Re-use exact v2 field decoding by appending a synthetic MAC under an ephemeral key?
    // Even faster & zero-crypto: compute exact v2 body MAC only? No, parsing body directly is zero-crypto
    // and guarantees 100% parity with v2 validation!
    if body.is_empty() {
        return Err(WireError::TooShort);
    }
    let expected_b0 = (PROTOCOL_VERSION << 4) | (mtype as u8);
    if body[0] != expected_b0 {
        return Err(WireError::BadVersion(body[0] >> 4));
    }
    // Synthesize a local-only MAC with an all-zero ephemeral key for `decode_packet_with_cache`
    // ONLY AFTER outer Ed25519 / X25519-BLAKE3 authentication has already succeeded, avoiding
    // duplicating 450 lines of v2 field validation (~10 KiB saved in veerd!).
    let origin = if body.len() >= 4 {
        NodeId::new(u16::from_be_bytes([body[2], body[3]])).map_err(WireError::BadNodeId)?
    } else {
        return Err(WireError::TooShort);
    };
    let dummy_psk = [0u8; 32];
    let key = derive_node_key(&dummy_psk, origin);
    let mut tmp = Vec::with_capacity(body.len() + AUTH_TAG_LEN);
    tmp.extend_from_slice(body);
    let tag = if matches!(mtype, MsgType::Probe | MsgType::MtuProbe) {
        compute_tag(&key, body)
    } else {
        if body.len() < 2 {
            return Err(WireError::TooShort);
        }
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&body[..1]);
        h.update(&[0u8]);
        h.update(&body[2..]);
        let hash = h.finalize();
        let mut t = [0u8; AUTH_TAG_LEN];
        t.copy_from_slice(&hash.as_bytes()[..AUTH_TAG_LEN]);
        t
    };
    tmp.extend_from_slice(&tag);
    let mut cache = NodeKeyCache::new();
    cache.insert_verified(origin, key);
    decode_packet_with_cache(&tmp, &dummy_psk, &mut cache)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_roundtrip_and_tamper() {
        let psk = [0x42u8; 32];
        let p = ProbePacket {
            flags: 0,
            src: NodeId::new(1).unwrap(),
            dst: NodeId::new(2).unwrap(),
            active_tx_id: 0,
            probe_tx_id: 0,
            boot_epoch: 1_766_160_000_000_001,
            seq: 42,
            tx_mono_raw_ns: 9_876_543_210_123_456,
            echo_peer_epoch: 1_766_160_000_000_002,
            echo_seq: 41,
            echo_dwell_ns: 3_500_000,
        };
        let mut wire = encode_probe(&p, &psk).unwrap();
        assert_eq!(wire.len(), 72);
        assert_eq!(wire[6..8], [0, 0]);
        assert_eq!(decode_packet(&wire, &psk).unwrap(), Packet::Probe(p));
        wire[20] ^= 1;
        assert_eq!(decode_packet(&wire, &psk), Err(WireError::BadAuth));

        // v0.4.0 transport bytes in buf[6..8] round-trip and are MAC-protected.
        let p_mt = ProbePacket {
            active_tx_id: 2,
            probe_tx_id: 3,
            ..p
        };
        let mut wire_mt = encode_probe(&p_mt, &psk).unwrap();
        assert_eq!(wire_mt[6], 2);
        assert_eq!(wire_mt[7], 3);
        assert_eq!(decode_packet(&wire_mt, &psk).unwrap(), Packet::Probe(p_mt));
        wire_mt[6] ^= 1;
        assert_eq!(decode_packet(&wire_mt, &psk), Err(WireError::BadAuth));
        wire_mt[6] ^= 1;
        wire_mt[7] ^= 1;
        assert_eq!(decode_packet(&wire_mt, &psk), Err(WireError::BadAuth));
    }

    #[test]
    fn lsa_ttl_decrement_preserves_origin_mac() {
        let psk = [0x77u8; 32];
        let lsa = EdgeLsaPacket {
            origin: NodeId::new(4).unwrap(),
            ttl: 4,
            boot_epoch: 1000,
            lsa_seq: 5,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                flags: LSA_FLAG_MTU_VERIFIED,
                peer_epoch: 999,
                raw_offset_ns: 100_000_000,
                baseline_offset_ns: 99_000_000,
                p95_offset_ns: 102_000_000,
                jitter_us: 250,
                loss_long_ppm: 10_000,
                loss_short_ppm: 20_000,
                capacity_mbps_x10: 4800,
                residual_mbps_x10: 4700,
                effective_mtu: 8976,
                attr_gen16: 0,
                indep_rtt_us: 107_000,
            }],
        };
        let mut wire = encode_edge_lsa(&lsa, &psk).unwrap();
        assert_eq!(decrement_lsa_ttl_in_place(&mut wire), Some(3));
        let Packet::EdgeLsa(decoded) = decode_packet(&wire, &psk).unwrap() else {
            panic!("expected EdgeLsa");
        };
        assert_eq!(decoded.ttl, 3);
        assert_eq!(decoded.entries[0].loss_short_ppm, 20_000);
        // Changing origin must fail auth (per-node derived key!)
        wire[3] = 3;
        assert_eq!(decode_packet(&wire, &psk), Err(WireError::BadAuth));
    }

    #[test]
    fn fragmented_lsa_and_key_cache_roundtrip() {
        let psk = [0x99u8; 32];
        let origin = NodeId::new(1).unwrap();
        let mut cache = NodeKeyCache::new();
        let key = cache.get_or_derive(&psk, origin);
        let entries: Vec<EdgeLsaEntry> = (2u16..=21u16)
            .map(|pid| EdgeLsaEntry {
                peer_id: NodeId::new(pid).unwrap(),
                flags: LSA_FLAG_IFACE_DOWN | LSA_FLAG_LINK_DOWN,
                peer_epoch: 1,
                raw_offset_ns: 10_000_000,
                baseline_offset_ns: 10_000_000,
                p95_offset_ns: 11_000_000,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 900,
                effective_mtu: 1420,
                attr_gen16: 42,
                indep_rtt_us: 20_000,
            })
            .collect();
        let frags = encode_edge_lsa_fragments_with_caps(
            origin,
            12,
            55,
            7,
            LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT,
            &entries,
            &key,
        )
        .unwrap();
        assert_eq!(frags.len(), 2);
        let mut decoded_entries = Vec::new();
        for (i, f) in frags.iter().enumerate() {
            let Packet::EdgeLsa(d) = decode_packet_with_cache(f, &psk, &mut cache).unwrap() else {
                panic!("expected EdgeLsa");
            };
            assert_eq!(d.frag_idx, i as u8);
            assert_eq!(d.frag_cnt, 2);
            assert_eq!(d.ttl, 12);
            assert_eq!(d.caps, LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT);
            assert_eq!(d.entries[0].attr_gen16, 42);
            assert_eq!(
                d.entries[0].flags & LSA_FLAG_IFACE_DOWN,
                LSA_FLAG_IFACE_DOWN
            );
            decoded_entries.extend(d.entries);
        }
        assert_eq!(decoded_entries.len(), 20);
        // Tampering with caps (buf[7]) must fail MAC verification.
        let mut tampered = frags[0].clone();
        tampered[7] ^= 0x01;
        assert_eq!(
            decode_packet_with_cache(&tampered, &psk, &mut cache),
            Err(WireError::BadAuth)
        );
    }

    #[test]
    fn flex_algo_packet_roundtrip_and_ttl_decrement() {
        let psk = [0x55u8; 32];
        let pkt = FlexAlgoPacket {
            origin: NodeId::new(3).unwrap(),
            ttl: 6,
            boot_epoch: 12345,
            seq: 9,
            algo: 128,
            participating: true,
            priority: 200,
            fad_digest: [0xab; 16],
        };
        let mut wire = encode_flex_algo(&pkt, &psk).unwrap();
        assert_eq!(wire.len(), FLEX_ALGO_PACKET_LEN);
        assert_eq!(decrement_flex_algo_ttl_in_place(&mut wire), Some(5));
        let Packet::FlexAlgo(dec) = decode_packet(&wire, &psk).unwrap() else {
            panic!("expected FlexAlgo");
        };
        assert_eq!(dec.ttl, 5);
        assert_eq!(dec.algo, 128);
        assert!(dec.participating);
        assert_eq!(dec.priority, 200);
        assert_eq!(dec.fad_digest, [0xab; 16]);
        wire[30] ^= 0xff;
        assert_eq!(decode_packet(&wire, &psk), Err(WireError::BadAuth));
    }

    #[test]
    fn edge_attr_roundtrip_ttl_decrement_and_limits() {
        let psk = [0x42u8; 32];
        let origin = NodeId::new(1).unwrap();
        let pkt = EdgeAttrPacket {
            origin,
            ttl: 6,
            boot_epoch: 100,
            seq: 3,
            entries: vec![EdgeAttrEntry {
                peer_id: NodeId::new(2).unwrap(),
                attr_gen16: 7,
                affinity_bits: 0x05,
                quantized_delay_us: -1500,
                srlg_ids: vec![10, 20, 30],
            }],
        };
        let mut wire = encode_edge_attr(&pkt, &psk).unwrap();
        assert_eq!(wire.len(), EDGE_ATTR_HEADER_LEN + 16 + 12 + AUTH_TAG_LEN);
        assert_eq!(decrement_edge_attr_ttl_in_place(&mut wire), Some(5));
        let Packet::EdgeAttr(dec) = decode_packet(&wire, &psk).unwrap() else {
            panic!("expected EdgeAttr");
        };
        assert_eq!(dec.ttl, 5);
        assert_eq!(dec.entries.len(), 1);
        assert_eq!(dec.entries[0].attr_gen16, 7);
        assert_eq!(dec.entries[0].affinity_bits, 0x05);
        assert_eq!(dec.entries[0].quantized_delay_us, -1500);
        assert_eq!(dec.entries[0].srlg_ids, vec![10, 20, 30]);

        wire[28] ^= 0x01;
        assert_eq!(decode_packet(&wire, &psk), Err(WireError::BadAuth));

        let bad = EdgeAttrPacket {
            entries: vec![EdgeAttrEntry {
                peer_id: NodeId::new(2).unwrap(),
                attr_gen16: 1,
                affinity_bits: 0,
                quantized_delay_us: 0,
                srlg_ids: vec![1; MAX_SRLG_PER_EDGE + 1],
            }],
            ..pkt
        };
        assert!(matches!(
            encode_edge_attr(&bad, &psk),
            Err(WireError::TooManyEntries(_))
        ));
    }

    #[test]
    fn endpoint_observe_and_punch_coord_roundtrip_v4_v6() {
        let psk = [0x33u8; 32];
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let eo_v4 = EndpointObservePacket {
            origin: n2,
            ttl: 6,
            target_node: n1,
            boot_epoch: 10,
            seq: 1,
            observed_ip: "198.51.100.10".parse().unwrap(),
            observed_port: 51901,
            handshake_age_s: 12,
            pubkey_hash: [0xaa; 16],
            reflector_ip_hash: [0xbb; 12],
        };
        let mut w1 = encode_endpoint_observe(&eo_v4, &psk).unwrap();
        assert_eq!(w1.len(), ENDPOINT_OBSERVE_PACKET_LEN);
        assert_eq!(decrement_endpoint_observe_ttl_in_place(&mut w1), Some(5));
        let Packet::EndpointObserve(d1) = decode_packet(&w1, &psk).unwrap() else {
            panic!("expected EndpointObserve");
        };
        assert_eq!(d1.ttl, 5);
        assert_eq!(
            d1.observed_ip,
            "198.51.100.10".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(d1.observed_port, 51901);

        let pc_v6 = PunchCoordPacket {
            origin: n1,
            ttl: 8,
            dst_node: n2,
            boot_epoch: 11,
            seq: 2,
            punch_id: 99,
            initiator_ip: "2001:db8::1".parse().unwrap(),
            initiator_port: 51902,
            window_ms: 3000,
            initiator_pubkey_hash: [0x11; 16],
            target_pubkey_hash: [0x22; 16],
        };
        let mut w2 = encode_punch_coord(&pc_v6, &psk).unwrap();
        assert_eq!(w2.len(), PUNCH_COORD_PACKET_LEN);
        assert_eq!(decrement_punch_coord_ttl_in_place(&mut w2), Some(7));
        let Packet::PunchCoord(d2) = decode_packet(&w2, &psk).unwrap() else {
            panic!("expected PunchCoord");
        };
        assert_eq!(d2.ttl, 7);
        assert_eq!(
            d2.initiator_ip,
            "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(d2.initiator_pubkey_hash, [0x11; 16]);
        assert_eq!(d2.target_pubkey_hash, [0x22; 16]);

        w2[40] ^= 0x01;
        assert_eq!(decode_packet(&w2, &psk), Err(WireError::BadAuth));
    }

    #[test]
    fn key_cache_ignores_unauthenticated_node_ids() {
        let psk = [0x55u8; 32];
        let mut cache = NodeKeyCache::new();
        for id in 10u16..20u16 {
            let p = ProbePacket {
                flags: 0,
                src: NodeId::new(id).unwrap(),
                dst: NodeId::new(1).unwrap(),
                active_tx_id: 0,
                probe_tx_id: 0,
                boot_epoch: 1,
                seq: 1,
                tx_mono_raw_ns: 0,
                echo_peer_epoch: 0,
                echo_seq: 0,
                echo_dwell_ns: 0,
            };
            let mut bad = encode_probe(&p, &psk).unwrap();
            bad[PROBE_PACKET_LEN - 1] ^= 0xff;
            assert_eq!(
                decode_packet_with_cache(&bad, &psk, &mut cache),
                Err(WireError::BadAuth)
            );
        }
        assert!(cache.keys.is_empty());

        let good_src = NodeId::new(42).unwrap();
        let good = ProbePacket {
            flags: 0,
            src: good_src,
            dst: NodeId::new(1).unwrap(),
            active_tx_id: 0,
            probe_tx_id: 0,
            boot_epoch: 1,
            seq: 1,
            tx_mono_raw_ns: 0,
            echo_peer_epoch: 0,
            echo_seq: 0,
            echo_dwell_ns: 0,
        };
        let wire = encode_probe(&good, &psk).unwrap();
        assert!(decode_packet_with_cache(&wire, &psk, &mut cache).is_ok());
        assert_eq!(cache.keys.len(), 1);
        assert!(cache.keys.contains_key(&good_src));
    }

    #[test]
    fn edge_transport_roundtrip_ttl_decrement_and_limits() {
        let psk = [0x33u8; 32];
        let pkt = EdgeTransportPacket {
            origin: NodeId::new(2).unwrap(),
            ttl: 4,
            boot_epoch: 12345,
            seq: 7,
            entries: vec![EdgeTransportEntry {
                peer_id: NodeId::new(1).unwrap(),
                active_tx_echo: 2,
                transports: vec![
                    EdgeTransportMetric {
                        tx_id: 1,
                        flags: EDGE_TX_FLAG_IS_REF | EDGE_TX_FLAG_MTU_VERIFIED,
                        delta_ns_vs_ref: 0,
                        jitter_us: 350,
                        loss_short_ppm: 0,
                        loss_long_ppm: 100,
                        effective_mtu: 1420,
                    },
                    EdgeTransportMetric {
                        tx_id: 2,
                        flags: EDGE_TX_FLAG_MTU_VERIFIED,
                        delta_ns_vs_ref: -4_500_000,
                        jitter_us: 200,
                        loss_short_ppm: 0,
                        loss_long_ppm: 0,
                        effective_mtu: 1400,
                    },
                ],
            }],
        };
        let mut wire = encode_edge_transport(&pkt, &psk).unwrap();
        assert_eq!(
            decode_packet(&wire, &psk).unwrap(),
            Packet::EdgeTransport(pkt.clone())
        );

        assert_eq!(decrement_edge_transport_ttl_in_place(&mut wire), Some(3));
        let mut exp = pkt.clone();
        exp.ttl = 3;
        assert_eq!(
            decode_packet(&wire, &psk).unwrap(),
            Packet::EdgeTransport(exp)
        );

        // Tampering payload fails MAC
        let mut bad = wire.clone();
        bad[EDGE_TRANSPORT_HEADER_LEN + 8] ^= 0x01;
        assert_eq!(decode_packet(&bad, &psk), Err(WireError::BadAuth));

        // Invalid tx_id rejected on encode
        let mut invalid = pkt;
        invalid.entries[0].transports[0].tx_id = 5;
        assert_eq!(
            encode_edge_transport(&invalid, &psk),
            Err(WireError::BadLength)
        );
    }
}
