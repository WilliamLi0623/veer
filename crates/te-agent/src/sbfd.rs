// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal authenticated S-BFD-style 50 ms end-to-end keepalive probe for Color 30.
//! Wire format (48 bytes):
//!   [0..4]   magic = b"SBFD"
//!   [4]      version = 1
//!   [5]      flags (bit 0 = is_reply)
//!   [6]      path_slot (0 = primary, 1 = backup)
//!   [7]      reserved = 0
//!   [8..10]  src_node_id (be16)
//!   [10..12] dst_node_id (be16)
//!   [12..20] seq (be64)
//!   [20..28] tx_mono_raw_ns (be64)
//!   [28..32] reserved = 0
//!   [32..48] truncated BLAKE3 keyed MAC (16 bytes)

use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use te_common::NodeId;

pub const SBFD_MAGIC: &[u8; 4] = b"SBFD";
pub const SBFD_WIRE_LEN: usize = 48;
pub const SBFD_FLAG_REPLY: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbfdPacket {
    pub is_reply: bool,
    pub path_slot: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub seq: u64,
    pub tx_mono_raw_ns: i64,
}

fn sbfd_mac(psk: &[u8; 32], body: &[u8]) -> [u8; 16] {
    let key = blake3::derive_key("sr-asymmetric-te sbfd v1", psk);
    let hash = blake3::keyed_hash(&key, body);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

pub fn encode_sbfd(pkt: &SbfdPacket, psk: &[u8; 32]) -> [u8; SBFD_WIRE_LEN] {
    let mut buf = [0u8; SBFD_WIRE_LEN];
    buf[0..4].copy_from_slice(SBFD_MAGIC);
    buf[4] = 1;
    buf[5] = if pkt.is_reply { SBFD_FLAG_REPLY } else { 0 };
    buf[6] = pkt.path_slot;
    buf[8..10].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[10..12].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[12..20].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[20..28].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    let mac = sbfd_mac(psk, &buf[..32]);
    buf[32..48].copy_from_slice(&mac);
    buf
}

pub fn decode_sbfd(buf: &[u8], psk: &[u8; 32]) -> Option<SbfdPacket> {
    if buf.len() != SBFD_WIRE_LEN || &buf[0..4] != SBFD_MAGIC || buf[4] != 1 {
        return None;
    }
    let expected = sbfd_mac(psk, &buf[..32]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ buf[32 + i];
    }
    if diff != 0 {
        return None;
    }
    let src = NodeId::new(u16::from_be_bytes([buf[8], buf[9]])).ok()?;
    let dst = NodeId::new(u16::from_be_bytes([buf[10], buf[11]])).ok()?;
    Some(SbfdPacket {
        is_reply: (buf[5] & SBFD_FLAG_REPLY) != 0,
        path_slot: buf[6],
        src,
        dst,
        seq: u64::from_be_bytes(buf[12..20].try_into().ok()?),
        tx_mono_raw_ns: i64::from_be_bytes(buf[20..28].try_into().ok()?),
    })
}

/// Opens a non-blocking UDP socket inside `netns` bound to `vrf_name` (e.g. `vrf-c10`)
/// for S-BFD reflection and sending with per-send `SO_MARK` or dedicated marked sockets.
#[cfg(target_os = "linux")]
pub fn open_sbfd_sockets_in_netns(
    netns: &str,
    vrf_name: &str,
    port: u16,
    primary_mark: Option<u32>,
    backup_mark: Option<u32>,
) -> Result<(std::net::UdpSocket, Option<std::net::UdpSocket>, Option<std::net::UdpSocket>), String> {
    let netns = netns.to_string();
    let vrf = vrf_name.to_string();
    let h = std::thread::spawn(move || -> Result<_, String> {
        use std::os::unix::io::AsRawFd;
        let ns_path = format!("/run/netns/{netns}");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(format!("setns failed: {}", std::io::Error::last_os_error()));
        }
        let make_sock = |bind_port: u16, mark: Option<u32>| -> Result<std::net::UdpSocket, String> {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|e| format!("sbfd socket failed: {e}"))?;
            s.set_reuse_address(true).map_err(|e| e.to_string())?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            let ifb = vrf.as_bytes();
            if unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    ifb.as_ptr() as *const _,
                    ifb.len() as _,
                )
            } != 0
            {
                return Err(format!(
                    "sbfd SO_BINDTODEVICE({vrf}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if let Some(m) = mark {
                let mv: libc::c_uint = m;
                if unsafe {
                    libc::setsockopt(
                        s.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        &mv as *const _ as *const _,
                        std::mem::size_of::<libc::c_uint>() as _,
                    )
                } != 0
                {
                    return Err(format!(
                        "sbfd SO_MARK({m}) failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, bind_port)).into())
                .map_err(|e| format!("sbfd bind({bind_port}) failed: {e}"))?;
            Ok(s.into())
        };
        let reflector = make_sock(port, None)?;
        let tx_primary = match primary_mark {
            Some(m) => Some(make_sock(0, Some(m))?),
            None => None,
        };
        let tx_backup = match backup_mark {
            Some(m) => Some(make_sock(0, Some(m))?),
            None => None,
        };
        Ok((reflector, tx_primary, tx_backup))
    });
    h.join().map_err(|_| "sbfd netns thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_sockets_in_netns(
    _netns: &str,
    _vrf_name: &str,
    _port: u16,
    _primary_mark: Option<u32>,
    _backup_mark: Option<u32>,
) -> Result<(std::net::UdpSocket, Option<std::net::UdpSocket>, Option<std::net::UdpSocket>), String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok((s.into(), None, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbfd_roundtrip_and_mac_reject() {
        let psk = [0x42u8; 32];
        let p = SbfdPacket {
            is_reply: false,
            path_slot: 1,
            src: NodeId::new(1).unwrap(),
            dst: NodeId::new(4).unwrap(),
            seq: 99,
            tx_mono_raw_ns: 123_456_789,
        };
        let mut wire = encode_sbfd(&p, &psk);
        assert_eq!(decode_sbfd(&wire, &psk), Some(p));
        wire[15] ^= 0xff;
        assert_eq!(decode_sbfd(&wire, &psk), None);
    }
}
