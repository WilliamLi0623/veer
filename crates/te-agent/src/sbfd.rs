// SPDX-License-Identifier: MIT OR Apache-2.0
//! Authenticated S-BFD-style 20 ms end-to-end keepalive probe for Color 30.
//! Hardened per Mythos Stage 3 review (closes C2, M1, M2, M3, M4):
//!   - Derived `SbfdKey` computed ONCE at startup (never per-packet).
//!   - Explicit `fast_probe_src` overlay bind (never `0.0.0.0:0`).
//!   - Strict anti-replay (`seq > last_seq`), `src == expected_dst`, and freshness check.
//!   - Re-arm zeroes timestamps and requires >= 3 replies before failover is armed.
//!   - Continuous probing while on backup + 10 s uninterrupted primary hold before recovery.

use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use te_common::NodeId;

pub const SBFD_MAGIC: &[u8; 4] = b"SBFD";
pub const SBFD_WIRE_LEN: usize = 48;
pub const SBFD_FLAG_REPLY: u8 = 0x01;
pub const SBFD_MIN_ARM_REPLIES: u64 = 3;
pub const SBFD_MAX_FRESHNESS_NS: u64 = 1_000_000_000; // 1 s
pub const SBFD_RECOVERY_HOLD_NS: u64 = 10_000_000_000; // 10 s

#[derive(Clone, Copy)]
pub struct SbfdKey([u8; 32]);

impl SbfdKey {
    pub fn from_psk(psk: &[u8; 32]) -> Self {
        Self(blake3::derive_key("sr-asymmetric-te sbfd v1", psk))
    }

    fn mac(&self, body: &[u8]) -> [u8; 16] {
        let hash = blake3::keyed_hash(&self.0, body);
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbfdPacket {
    pub is_reply: bool,
    pub path_slot: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub seq: u64,
    pub tx_mono_raw_ns: i64,
}

pub fn encode_sbfd(pkt: &SbfdPacket, key: &SbfdKey) -> [u8; SBFD_WIRE_LEN] {
    let mut buf = [0u8; SBFD_WIRE_LEN];
    buf[0..4].copy_from_slice(SBFD_MAGIC);
    buf[4] = 1;
    buf[5] = if pkt.is_reply { SBFD_FLAG_REPLY } else { 0 };
    buf[6] = pkt.path_slot;
    buf[8..10].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[10..12].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[12..20].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[20..28].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    let mac = key.mac(&buf[..32]);
    buf[32..48].copy_from_slice(&mac);
    buf
}

pub fn decode_sbfd(buf: &[u8], key: &SbfdKey) -> Option<SbfdPacket> {
    if buf.len() != SBFD_WIRE_LEN || &buf[0..4] != SBFD_MAGIC || buf[4] != 1 {
        return None;
    }
    let expected = key.mac(&buf[..32]);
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

/// Pure, virtual-clock-testable S-BFD session state machine (Mythos M1/M2/M3).
#[derive(Debug, Clone, Default)]
pub struct SbfdSlotState {
    pub rx_count: u64,
    pub last_rx_ns: u64,
    pub last_seq: u64,
    pub rtt_ms: f64,
    pub replay_drops: u64,
    pub stale_drops: u64,
}

impl SbfdSlotState {
    pub fn reset(&mut self) {
        self.rx_count = 0;
        self.last_rx_ns = 0;
        self.last_seq = 0;
        self.rtt_ms = 0.0;
    }

    pub fn is_alive(&self, now_ns: u64, timeout_ns: u64) -> bool {
        self.rx_count >= SBFD_MIN_ARM_REPLIES
            && self.last_rx_ns > 0
            && now_ns.saturating_sub(self.last_rx_ns) <= timeout_ns
    }

    pub fn is_dead(&self, now_ns: u64, armed_ns: u64, timeout_ns: u64) -> bool {
        self.rx_count >= SBFD_MIN_ARM_REPLIES
            && self.last_rx_ns > 0
            && now_ns.saturating_sub(self.last_rx_ns) > timeout_ns
            && now_ns.saturating_sub(armed_ns) > timeout_ns
    }
}

#[derive(Debug, Clone)]
pub struct SbfdSessionState {
    pub my_id: NodeId,
    pub peer_id: NodeId,
    pub armed_ns: u64,
    pub pri: SbfdSlotState,
    pub bk: SbfdSlotState,
    pub primary_failed: bool,
    pub pri_healthy_since_ns: Option<u64>,
    pub failover_count: u64,
}

impl SbfdSessionState {
    pub fn new(my_id: NodeId, peer_id: NodeId, now_ns: u64) -> Self {
        Self {
            my_id,
            peer_id,
            armed_ns: now_ns,
            pri: SbfdSlotState::default(),
            bk: SbfdSlotState::default(),
            primary_failed: false,
            pri_healthy_since_ns: None,
            failover_count: 0,
        }
    }

    /// Clears stale timestamps and counters when the primary slot path changes (Mythos M1).
    pub fn on_primary_path_changed(&mut self, now_ns: u64) {
        self.pri.reset();
        self.armed_ns = now_ns;
        self.pri_healthy_since_ns = None;
    }

    /// Clears stale timestamps when the backup slot path changes.
    pub fn on_backup_path_changed(&mut self) {
        self.bk.reset();
    }

    /// Validates source node, strict sequence monotonicity, and echo freshness (Mythos M3).
    pub fn on_reply(&mut self, pkt: &SbfdPacket, now_ns: u64) -> bool {
        if !pkt.is_reply || pkt.dst != self.my_id || pkt.src != self.peer_id {
            return false;
        }
        let slot = match pkt.path_slot {
            0 => &mut self.pri,
            1 => &mut self.bk,
            _ => return false,
        };
        if pkt.seq <= slot.last_seq {
            slot.replay_drops += 1;
            return false;
        }
        if pkt.tx_mono_raw_ns <= 0 {
            slot.stale_drops += 1;
            return false;
        }
        let tx = pkt.tx_mono_raw_ns as u64;
        if tx > now_ns || now_ns.saturating_sub(tx) > SBFD_MAX_FRESHNESS_NS {
            slot.stale_drops += 1;
            return false;
        }
        slot.last_seq = pkt.seq;
        slot.last_rx_ns = now_ns;
        slot.rx_count += 1;
        slot.rtt_ms = (now_ns - tx) as f64 / 1_000_000.0;
        true
    }

    /// Returns true strictly once on primary death while backup is confirmed alive.
    pub fn should_failover(&self, now_ns: u64, timeout_ns: u64) -> bool {
        !self.primary_failed
            && self.pri.is_dead(now_ns, self.armed_ns, timeout_ns)
            && self.bk.is_alive(now_ns, timeout_ns)
    }

    /// Marks primary as failed (suppresses CSPF oscillation back to silent blackhole).
    pub fn mark_failed_over(&mut self) {
        self.primary_failed = true;
        self.pri_healthy_since_ns = None;
        self.failover_count += 1;
    }

    /// Tracks continuous primary health while failed over; clears `primary_failed` only after `hold_ns`.
    pub fn check_recovery(&mut self, now_ns: u64, timeout_ns: u64, hold_ns: u64) -> bool {
        if !self.primary_failed {
            return false;
        }
        if self.pri.is_alive(now_ns, timeout_ns) {
            let since = *self.pri_healthy_since_ns.get_or_insert(now_ns);
            if now_ns.saturating_sub(since) >= hold_ns {
                self.primary_failed = false;
                self.pri_healthy_since_ns = None;
                return true;
            }
        } else {
            self.pri_healthy_since_ns = None;
        }
        false
    }
}

/// Opens the VRF-bound S-BFD reflector socket inside `netns`.
#[cfg(target_os = "linux")]
pub fn open_sbfd_reflector_in_netns(
    netns: &str,
    vrf_name: &str,
    bind_ip: Ipv4Addr,
    port: u16,
) -> Result<std::net::UdpSocket, String> {
    let netns = netns.to_string();
    let vrf = vrf_name.to_string();
    let h = std::thread::spawn(move || -> Result<std::net::UdpSocket, String> {
        use std::os::unix::io::AsRawFd;
        let ns_path = format!("/run/netns/{netns}");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(format!("setns failed: {}", std::io::Error::last_os_error()));
        }
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("sbfd reflector socket failed: {e}"))?;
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
        s.bind(&SocketAddr::V4(SocketAddrV4::new(bind_ip, port)).into())
            .map_err(|e| format!("sbfd bind({bind_ip}:{port}) failed: {e}"))?;
        Ok(s.into())
    });
    h.join().map_err(|_| "sbfd reflector thread panicked".to_string())?
}

/// Opens a pair of `SO_MARK`-tagged S-BFD TX sockets explicitly bound to `src_ip` (Mythos C2!).
#[cfg(target_os = "linux")]
pub fn open_sbfd_tx_pair_in_netns(
    netns: &str,
    vrf_name: &str,
    src_ip: Ipv4Addr,
    primary_mark: u32,
    backup_mark: u32,
) -> Result<(std::net::UdpSocket, std::net::UdpSocket), String> {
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
        let make = |mark: u32| -> Result<std::net::UdpSocket, String> {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|e| format!("sbfd tx socket failed: {e}"))?;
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
                    "sbfd tx SO_BINDTODEVICE({vrf}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mv: libc::c_uint = mark;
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
                    "sbfd tx SO_MARK({mark}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // CRITICAL (Mythos C2): bind explicitly to overlay source IP inside VRF!
            s.bind(&SocketAddr::V4(SocketAddrV4::new(src_ip, 0)).into())
                .map_err(|e| format!("sbfd tx bind({src_ip}:0) failed: {e}"))?;
            Ok(s.into())
        };
        Ok((make(primary_mark)?, make(backup_mark)?))
    });
    h.join().map_err(|_| "sbfd tx thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_reflector_in_netns(
    _netns: &str,
    _vrf_name: &str,
    _bind_ip: Ipv4Addr,
    _port: u16,
) -> Result<std::net::UdpSocket, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok(s.into())
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_tx_pair_in_netns(
    _netns: &str,
    _vrf_name: &str,
    _src_ip: Ipv4Addr,
    _primary_mark: u32,
    _backup_mark: u32,
) -> Result<(std::net::UdpSocket, std::net::UdpSocket), String> {
    let s1 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s1.set_nonblocking(true).map_err(|e| e.to_string())?;
    s1.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    let s2 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s2.set_nonblocking(true).map_err(|e| e.to_string())?;
    s2.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok((s1.into(), s2.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_reply(src: u16, dst: u16, slot: u8, seq: u64, tx_ns: i64) -> SbfdPacket {
        SbfdPacket {
            is_reply: true,
            path_slot: slot,
            src: NodeId::new(src).unwrap(),
            dst: NodeId::new(dst).unwrap(),
            seq,
            tx_mono_raw_ns: tx_ns,
        }
    }

    #[test]
    fn sbfd_roundtrip_and_mac_reject() {
        let key = SbfdKey::from_psk(&[0x42u8; 32]);
        let p = mk_reply(4, 1, 1, 99, 123_456_789);
        let mut wire = encode_sbfd(&p, &key);
        assert_eq!(decode_sbfd(&wire, &key), Some(p));
        wire[15] ^= 0xff;
        assert_eq!(decode_sbfd(&wire, &key), None);
    }

    #[test]
    fn sbfd_rearm_zeroes_state_and_requires_3_replies() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1080 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1080 + seq * 20) * ms));
        }
        sm.on_primary_path_changed(2000 * ms);
        assert!(!sm.should_failover(2200 * ms, 80 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 1, 2100 * ms as i64), 2200 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 2, 2120 * ms as i64), 2220 * ms));
        assert!(!sm.should_failover(2400 * ms, 80 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 3, 2300 * ms as i64), 2400 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 4, 2400 * ms as i64), 2490 * ms));
        assert!(sm.should_failover(2500 * ms, 80 * ms));
    }

    #[test]
    fn sbfd_rejects_replay_stale_and_wrong_src() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 1, 1000 * ms as i64), 1080 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 10, 2000 * ms as i64), 2080 * ms));
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 10, 2050 * ms as i64), 2100 * ms));
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 9, 2050 * ms as i64), 2100 * ms));
        assert_eq!(sm.pri.replay_drops, 2);
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 11, 500 * ms as i64), 2200 * ms));
        assert_eq!(sm.pri.stale_drops, 1);
    }

    #[test]
    fn sbfd_recovery_requires_uninterrupted_hold() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 0);
        sm.mark_failed_over();
        for seq in 1..=3 {
            sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
        }
        assert!(!sm.check_recovery(1110 * ms, 80 * ms, 10_000 * ms));
        assert!(!sm.check_recovery(5000 * ms, 80 * ms, 10_000 * ms));
        assert_eq!(sm.pri_healthy_since_ns, None);
        let mut t = 6_000u64;
        let mut seq = 100u64;
        let mut recovered = false;
        while t <= 17_000 {
            sm.on_reply(&mk_reply(4, 1, 0, seq, (t - 20) as i64 * ms as i64), t * ms);
            if sm.check_recovery(t * ms, 80 * ms, 10_000 * ms) {
                recovered = true;
                break;
            }
            t += 20;
            seq += 1;
        }
        assert!(recovered);
        assert!(!sm.primary_failed);
    }
}
