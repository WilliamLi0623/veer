use crate::types::NodeId;
use std::fmt;

pub const PROTOCOL_VERSION: u8 = 1;
pub const AUTH_TAG_LEN: usize = 16;
pub const PROBE_PACKET_LEN: usize = 64;
pub const MAX_LSA_ENTRIES: usize = 16;
pub const LSA_HEADER_LEN: usize = 20;
pub const LSA_ENTRY_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Probe = 1,
    Train = 2,
    MtuProbe = 3,
    EdgeLsa = 4,
}

impl MsgType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Probe),
            2 => Some(Self::Train),
            3 => Some(Self::MtuProbe),
            4 => Some(Self::EdgeLsa),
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

/// Fixed 64-byte one-way probe packet matching docs/architecture-and-roadmap.md §2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePacket {
    pub flags: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u16,
    pub seq: u64,
    pub tx_mono_raw_ns: i64,
    pub echo_seq: u64,
    pub echo_raw_offset_ns: i64,
    pub echo_rx_count: u32,
    pub echo_peer_epoch: u16,
    pub reserved: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrainPacket {
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u16,
    pub train_id: u32,
    pub idx: u8,
    pub count: u8,
    pub tx_mono_raw_ns: i64,
    pub total_len: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtuProbePacket {
    pub is_ack: bool,
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u16,
    pub seq: u32,
    pub probe_size: u16,
}

/// Directed incoming edge observation advertised by `origin` (the receiver of `peer -> origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeLsaEntry {
    pub peer_id: NodeId,
    pub peer_epoch: u16,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub jitter_us: u32,
    pub loss_ppm: u32,
    pub capacity_mbps_x10: u32,
    pub residual_mbps_x10: u32,
    pub effective_mtu: u16,
    pub flags: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeLsaPacket {
    pub origin: NodeId,
    pub boot_epoch: u16,
    pub lsa_seq: u64,
    pub ttl: u8,
    pub entries: Vec<EdgeLsaEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Probe(ProbePacket),
    Train(TrainPacket),
    MtuProbe(MtuProbePacket),
    EdgeLsa(EdgeLsaPacket),
}

fn compute_tag(psk: &[u8; 32], body: &[u8]) -> [u8; AUTH_TAG_LEN] {
    let hash = blake3::keyed_hash(psk, body);
    let mut tag = [0u8; AUTH_TAG_LEN];
    tag.copy_from_slice(&hash.as_bytes()[..AUTH_TAG_LEN]);
    tag
}

/// Constant-time 16-byte tag comparison.
fn verify_tag(psk: &[u8; 32], buf: &[u8]) -> Result<(), WireError> {
    if buf.len() < 1 + AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let split = buf.len() - AUTH_TAG_LEN;
    let expected = compute_tag(psk, &buf[..split]);
    let actual = &buf[split..];
    let mut diff = 0u8;
    for i in 0..AUTH_TAG_LEN {
        diff |= expected[i] ^ actual[i];
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(WireError::BadAuth)
    }
}

pub fn encode_probe(pkt: &ProbePacket, psk: &[u8; 32]) -> Result<[u8; PROBE_PACKET_LEN], WireError> {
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
    buf[6..8].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[8..16].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    buf[24..32].copy_from_slice(&pkt.echo_seq.to_be_bytes());
    buf[32..40].copy_from_slice(&pkt.echo_raw_offset_ns.to_be_bytes());
    buf[40..44].copy_from_slice(&pkt.echo_rx_count.to_be_bytes());
    buf[44..46].copy_from_slice(&pkt.echo_peer_epoch.to_be_bytes());
    buf[46..48].copy_from_slice(&pkt.reserved.to_be_bytes());
    let tag = compute_tag(psk, &buf[..48]);
    buf[48..64].copy_from_slice(&tag);
    Ok(buf)
}

pub fn encode_train(
    pkt: &TrainPacket,
    payload_len: usize,
    psk: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    let total = payload_len.clamp(24 + AUTH_TAG_LEN, 1400);
    let mut buf = vec![0u8; total];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::Train as u8);
    buf[1] = pkt.idx;
    buf[2..4].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[6..8].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[8..12].copy_from_slice(&pkt.train_id.to_be_bytes());
    buf[12] = pkt.count;
    buf[13] = 0;
    buf[14..16].copy_from_slice(&(total as u16).to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    let tag = compute_tag(psk, &buf[..total - AUTH_TAG_LEN]);
    buf[total - AUTH_TAG_LEN..].copy_from_slice(&tag);
    Ok(buf)
}

/// Encodes an MTU probe (request padded to `probe_size` UDP payload bytes; ack is compact 32B).
pub fn encode_mtu_probe(pkt: &MtuProbePacket, psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    if pkt.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    let total = if pkt.is_ack {
        16 + AUTH_TAG_LEN
    } else {
        (pkt.probe_size as usize).clamp(16 + AUTH_TAG_LEN, 9000)
    };
    let mut buf = vec![0u8; total];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::MtuProbe as u8);
    buf[1] = u8::from(pkt.is_ack);
    buf[2..4].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[4..6].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[6..8].copy_from_slice(&pkt.boot_epoch.to_be_bytes());
    buf[8..12].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[12..14].copy_from_slice(&pkt.probe_size.to_be_bytes());
    buf[14..16].copy_from_slice(&(total as u16).to_be_bytes());
    let tag = compute_tag(psk, &buf[..total - AUTH_TAG_LEN]);
    buf[total - AUTH_TAG_LEN..].copy_from_slice(&tag);
    Ok(buf)
}

pub fn encode_edge_lsa(lsa: &EdgeLsaPacket, psk: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    if lsa.boot_epoch == 0 {
        return Err(WireError::ZeroEpoch);
    }
    if lsa.lsa_seq == 0 {
        return Err(WireError::ZeroSeq);
    }
    if lsa.entries.len() > MAX_LSA_ENTRIES {
        return Err(WireError::TooManyEntries(lsa.entries.len()));
    }
    let body_len = LSA_HEADER_LEN + lsa.entries.len() * LSA_ENTRY_LEN;
    let mut buf = vec![0u8; body_len + AUTH_TAG_LEN];
    buf[0] = (PROTOCOL_VERSION << 4) | (MsgType::EdgeLsa as u8);
    buf[1] = lsa.ttl;
    buf[2..4].copy_from_slice(&lsa.origin.get().to_be_bytes());
    buf[4..6].copy_from_slice(&lsa.boot_epoch.to_be_bytes());
    buf[6] = lsa.entries.len() as u8;
    buf[7] = 0;
    buf[8..16].copy_from_slice(&lsa.lsa_seq.to_be_bytes());
    buf[16..20].copy_from_slice(&0u32.to_be_bytes());

    for (i, e) in lsa.entries.iter().enumerate() {
        let o = LSA_HEADER_LEN + i * LSA_ENTRY_LEN;
        buf[o..o + 2].copy_from_slice(&e.peer_id.get().to_be_bytes());
        buf[o + 2..o + 4].copy_from_slice(&e.peer_epoch.to_be_bytes());
        buf[o + 4..o + 12].copy_from_slice(&e.raw_offset_ns.to_be_bytes());
        buf[o + 12..o + 20].copy_from_slice(&e.baseline_offset_ns.to_be_bytes());
        buf[o + 20..o + 24].copy_from_slice(&e.jitter_us.to_be_bytes());
        buf[o + 24..o + 28].copy_from_slice(&e.loss_ppm.to_be_bytes());
        buf[o + 28..o + 32].copy_from_slice(&e.capacity_mbps_x10.to_be_bytes());
        buf[o + 32..o + 36].copy_from_slice(&e.residual_mbps_x10.to_be_bytes());
        buf[o + 36..o + 38].copy_from_slice(&e.effective_mtu.to_be_bytes());
        buf[o + 38..o + 40].copy_from_slice(&e.flags.to_be_bytes());
    }
    let tag = compute_tag(psk, &buf[..body_len]);
    buf[body_len..].copy_from_slice(&tag);
    Ok(buf)
}

pub fn decode_packet(buf: &[u8], psk: &[u8; 32]) -> Result<Packet, WireError> {
    if buf.len() < 1 + AUTH_TAG_LEN {
        return Err(WireError::TooShort);
    }
    let ver = buf[0] >> 4;
    if ver != PROTOCOL_VERSION {
        return Err(WireError::BadVersion(ver));
    }
    let mtype = MsgType::from_u8(buf[0] & 0x0f).ok_or(WireError::UnknownType(buf[0] & 0x0f))?;
    verify_tag(psk, buf)?;

    match mtype {
        MsgType::Probe => {
            if buf.len() != PROBE_PACKET_LEN {
                return Err(WireError::BadLength);
            }
            let src = NodeId::new(u16::from_be_bytes([buf[2], buf[3]]))
                .map_err(WireError::BadNodeId)?;
            let dst = NodeId::new(u16::from_be_bytes([buf[4], buf[5]]))
                .map_err(WireError::BadNodeId)?;
            let boot_epoch = u16::from_be_bytes([buf[6], buf[7]]);
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            Ok(Packet::Probe(ProbePacket {
                flags: buf[1],
                src,
                dst,
                boot_epoch,
                seq,
                tx_mono_raw_ns: i64::from_be_bytes(buf[16..24].try_into().unwrap()),
                echo_seq: u64::from_be_bytes(buf[24..32].try_into().unwrap()),
                echo_raw_offset_ns: i64::from_be_bytes(buf[32..40].try_into().unwrap()),
                echo_rx_count: u32::from_be_bytes(buf[40..44].try_into().unwrap()),
                echo_peer_epoch: u16::from_be_bytes([buf[44], buf[45]]),
                reserved: u16::from_be_bytes([buf[46], buf[47]]),
            }))
        }
        MsgType::Train => {
            if buf.len() < 24 + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            let src = NodeId::new(u16::from_be_bytes([buf[2], buf[3]]))
                .map_err(WireError::BadNodeId)?;
            let dst = NodeId::new(u16::from_be_bytes([buf[4], buf[5]]))
                .map_err(WireError::BadNodeId)?;
            let boot_epoch = u16::from_be_bytes([buf[6], buf[7]]);
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let total_len = u16::from_be_bytes([buf[14], buf[15]]);
            if usize::from(total_len) != buf.len() {
                return Err(WireError::BadLength);
            }
            Ok(Packet::Train(TrainPacket {
                src,
                dst,
                boot_epoch,
                train_id: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
                idx: buf[1],
                count: buf[12],
                tx_mono_raw_ns: i64::from_be_bytes(buf[16..24].try_into().unwrap()),
                total_len,
            }))
        }
        MsgType::MtuProbe => {
            if buf.len() < 16 + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            let src = NodeId::new(u16::from_be_bytes([buf[2], buf[3]]))
                .map_err(WireError::BadNodeId)?;
            let dst = NodeId::new(u16::from_be_bytes([buf[4], buf[5]]))
                .map_err(WireError::BadNodeId)?;
            let boot_epoch = u16::from_be_bytes([buf[6], buf[7]]);
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let total_len = u16::from_be_bytes([buf[14], buf[15]]);
            if usize::from(total_len) != buf.len() {
                return Err(WireError::BadLength);
            }
            Ok(Packet::MtuProbe(MtuProbePacket {
                is_ack: buf[1] != 0,
                src,
                dst,
                boot_epoch,
                seq: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
                probe_size: u16::from_be_bytes([buf[12], buf[13]]),
            }))
        }
        MsgType::EdgeLsa => {
            if buf.len() < LSA_HEADER_LEN + AUTH_TAG_LEN {
                return Err(WireError::TooShort);
            }
            let origin = NodeId::new(u16::from_be_bytes([buf[2], buf[3]]))
                .map_err(WireError::BadNodeId)?;
            let boot_epoch = u16::from_be_bytes([buf[4], buf[5]]);
            if boot_epoch == 0 {
                return Err(WireError::ZeroEpoch);
            }
            let count = buf[6] as usize;
            if count > MAX_LSA_ENTRIES {
                return Err(WireError::TooManyEntries(count));
            }
            let expected_len = LSA_HEADER_LEN + count * LSA_ENTRY_LEN + AUTH_TAG_LEN;
            if buf.len() != expected_len {
                return Err(WireError::BadLength);
            }
            let lsa_seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if lsa_seq == 0 {
                return Err(WireError::ZeroSeq);
            }
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let o = LSA_HEADER_LEN + i * LSA_ENTRY_LEN;
                let peer_id = NodeId::new(u16::from_be_bytes([buf[o], buf[o + 1]]))
                    .map_err(WireError::BadNodeId)?;
                entries.push(EdgeLsaEntry {
                    peer_id,
                    peer_epoch: u16::from_be_bytes([buf[o + 2], buf[o + 3]]),
                    raw_offset_ns: i64::from_be_bytes(buf[o + 4..o + 12].try_into().unwrap()),
                    baseline_offset_ns: i64::from_be_bytes(buf[o + 12..o + 20].try_into().unwrap()),
                    jitter_us: u32::from_be_bytes(buf[o + 20..o + 24].try_into().unwrap()),
                    loss_ppm: u32::from_be_bytes(buf[o + 24..o + 28].try_into().unwrap()),
                    capacity_mbps_x10: u32::from_be_bytes(buf[o + 28..o + 32].try_into().unwrap()),
                    residual_mbps_x10: u32::from_be_bytes(buf[o + 32..o + 36].try_into().unwrap()),
                    effective_mtu: u16::from_be_bytes([buf[o + 36], buf[o + 37]]),
                    flags: u16::from_be_bytes([buf[o + 38], buf[o + 39]]),
                });
            }
            Ok(Packet::EdgeLsa(EdgeLsaPacket {
                origin,
                boot_epoch,
                lsa_seq,
                ttl: buf[1],
                entries,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_psk() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn probe_roundtrip_and_tamper_reject() {
        let psk = test_psk();
        let p = ProbePacket {
            flags: 0,
            src: NodeId::new(1).unwrap(),
            dst: NodeId::new(2).unwrap(),
            boot_epoch: 0x1234,
            seq: 42,
            tx_mono_raw_ns: 9_876_543_210_123_456,
            echo_seq: 41,
            echo_raw_offset_ns: -15_000_000_000,
            echo_rx_count: 100,
            echo_peer_epoch: 0x5678,
            reserved: 0,
        };
        let mut wire = encode_probe(&p, &psk).unwrap();
        assert_eq!(wire.len(), 64);
        assert_eq!(decode_packet(&wire, &psk).unwrap(), Packet::Probe(p));

        wire[20] ^= 0x01;
        assert_eq!(decode_packet(&wire, &psk), Err(WireError::BadAuth));
    }

    #[test]
    fn lsa_roundtrip() {
        let psk = test_psk();
        let lsa = EdgeLsaPacket {
            origin: NodeId::new(4).unwrap(),
            boot_epoch: 9,
            lsa_seq: 77,
            ttl: 4,
            entries: vec![EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                peer_epoch: 3,
                raw_offset_ns: 123_456_789_000_000,
                baseline_offset_ns: 123_456_700_000_000,
                jitter_us: 250,
                loss_ppm: 10_000,
                capacity_mbps_x10: 4800,
                residual_mbps_x10: 4700,
                effective_mtu: 8976,
                flags: 1,
            }],
        };
        let wire = encode_edge_lsa(&lsa, &psk).unwrap();
        assert_eq!(decode_packet(&wire, &psk).unwrap(), Packet::EdgeLsa(lsa));
    }

    #[test]
    fn mtu_probe_roundtrip() {
        let psk = test_psk();
        let mp = MtuProbePacket {
            is_ack: false,
            src: NodeId::new(1).unwrap(),
            dst: NodeId::new(2).unwrap(),
            boot_epoch: 7,
            seq: 99,
            probe_size: 1392,
        };
        let wire = encode_mtu_probe(&mp, &psk).unwrap();
        assert_eq!(wire.len(), 1392);
        assert_eq!(decode_packet(&wire, &psk).unwrap(), Packet::MtuProbe(mp));
    }
}
