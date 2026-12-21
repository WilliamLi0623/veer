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
use veer_common::NodeId;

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
        Self(blake3::derive_key("veer sbfd v1", psk))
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
    pub both_slots_dead_count: u64,
    both_dead_active: bool,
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
            both_slots_dead_count: 0,
            both_dead_active: false,
        }
    }

    /// Clears stale timestamps and counters when the primary slot path changes (Mythos M1).
    pub fn on_primary_path_changed(&mut self, now_ns: u64) {
        self.pri.reset();
        self.armed_ns = now_ns;
        self.pri_healthy_since_ns = None;
        self.both_dead_active = false;
    }

    /// Clears stale timestamps when the backup slot path changes.
    pub fn on_backup_path_changed(&mut self) {
        self.bk.reset();
        self.both_dead_active = false;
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
        slot.last_rx_ns = slot.last_rx_ns.max(now_ns);
        slot.rx_count += 1;
        // Guard against backward clamp underflow (Mythos 6.2 P2-2).
        slot.rtt_ms = now_ns.saturating_sub(tx) as f64 / 1_000_000.0;
        true
    }

    /// Returns true strictly once on primary death while backup is confirmed alive.
    /// P0-5: Supports independent primary and backup timeouts (e.g., 60 ms / 300 ms).
    pub fn should_failover(&self, now_ns: u64, pri_timeout_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.primary_failed
            && self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns)
            && self.bk.is_alive(now_ns, bk_timeout_ns)
    }

    /// Edge-triggered counter for simultaneous primary+backup slot timeouts (e.g. broken return path).
    pub fn check_both_slots_dead(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> bool {
        let pri_dead = self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns);
        let bk_dead = self.bk.is_dead(now_ns, self.armed_ns, bk_timeout_ns);
        if pri_dead && bk_dead && !self.bk.is_alive(now_ns, bk_timeout_ns) {
            if !self.both_dead_active {
                self.both_dead_active = true;
                self.both_slots_dead_count += 1;
                return true;
            }
        } else if self.pri.is_alive(now_ns, pri_timeout_ns)
            || self.bk.is_alive(now_ns, bk_timeout_ns)
        {
            self.both_dead_active = false;
        }
        false
    }

    /// P0-5: Returns the exact monotonic nanosecond deadline when the primary slot expires,
    /// allowing `tokio::select!` to wake immediately via `sleep_until` instead of waiting for a 20 ms tick.
    pub fn next_failover_deadline_ns(&self, pri_timeout_ns: u64) -> Option<u64> {
        if self.primary_failed || self.pri.rx_count < SBFD_MIN_ARM_REPLIES || self.pri.last_rx_ns == 0 {
            return None;
        }
        let d_rx = self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
        let d_arm = self.armed_ns.saturating_add(pri_timeout_ns);
        Some(d_rx.max(d_arm).saturating_add(1))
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

/// P1-1: Enables kernel `SO_TIMESTAMPNS` on a UDP socket so RX timestamps exclude userspace scheduling jitter.
#[cfg(target_os = "linux")]
pub fn enable_so_timestampns(fd: std::os::unix::io::RawFd) -> bool {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            &one as *const _ as *const _,
            std::mem::size_of::<libc::c_int>() as _,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct AlignedCmsg([u8; 256]);

/// P1-1: Non-blocking `recvmsg` extracting `SCM_TIMESTAMPNS` converted to `CLOCK_MONOTONIC_RAW`.
#[cfg(target_os = "linux")]
pub fn try_recv_udp_with_kernel_ts(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsg([0u8; 256]);
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut addr_storage as *mut _ as *mut _;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut _;
    hdr.msg_controllen = cmsg_buf.0.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut rx_ns = veer_probe::clock::mono_raw_ns();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS {
                let min_len = libc::CMSG_LEN(std::mem::size_of::<libc::timespec>() as u32) as usize;
                if (*cmsg).cmsg_len as usize >= min_len {
                    let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                    let tv: libc::timespec = std::ptr::read_unaligned(ts_ptr);
                    if tv.tv_sec != 0 || tv.tv_nsec != 0 {
                        let rt_ns = (tv.tv_sec as i64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(tv.tv_nsec as i64);
                        rx_ns = veer_probe::clock::realtime_to_mono_raw_ns(rt_ns);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
        }
    }
    let ip = Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
    let port = u16::from_be(addr_storage.sin_port);
    Ok((n as usize, SocketAddr::V4(SocketAddrV4::new(ip, port)), rx_ns))
}

/// P1-1: Async receive with kernel `SO_TIMESTAMPNS` (falls back to `mono_raw_ns` if unavailable).
#[cfg(target_os = "linux")]
pub async fn recv_udp_with_kernel_ts(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    loop {
        sock.readable().await?;
        match sock.try_io(tokio::io::Interest::READABLE, || {
            use std::os::unix::io::AsRawFd;
            let fd = sock.as_raw_fd();
            let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut _,
                iov_len: buf.len(),
            };
            let mut cmsg_buf = AlignedCmsg([0u8; 256]);
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_name = &mut addr_storage as *mut _ as *mut _;
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut _;
            hdr.msg_controllen = cmsg_buf.0.len() as _;

            let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut rx_ns = veer_probe::clock::mono_raw_ns();
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS {
                        let min_len = libc::CMSG_LEN(std::mem::size_of::<libc::timespec>() as u32) as usize;
                        if (*cmsg).cmsg_len as usize >= min_len {
                            let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                            let tv: libc::timespec = std::ptr::read_unaligned(ts_ptr);
                            if tv.tv_sec != 0 || tv.tv_nsec != 0 {
                                let rt_ns = (tv.tv_sec as i64)
                                    .saturating_mul(1_000_000_000)
                                    .saturating_add(tv.tv_nsec as i64);
                                rx_ns = veer_probe::clock::realtime_to_mono_raw_ns(rt_ns);
                            }
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                }
            }
            let ip = Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
            let port = u16::from_be(addr_storage.sin_port);
            Ok((n as usize, SocketAddr::V4(SocketAddrV4::new(ip, port)), rx_ns))
        }) {
            Ok(v) => return Ok(v),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

/// P2-4: Opens a single shared S-BFD TX socket (for `SO_MARK` cmsg + `sendmmsg`, Linux 5.17+).
#[cfg(target_os = "linux")]
pub fn open_sbfd_shared_tx_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    src_ip: Ipv4Addr,
    probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<std::net::UdpSocket, String> {
        use std::os::unix::io::AsRawFd;
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("sbfd shared tx socket failed: {e}"))?;
        s.set_nonblocking(true).map_err(|e| e.to_string())?;
        let ifb = vrf.as_bytes();
        if unsafe {
            libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, ifb.as_ptr() as *const _, ifb.len() as _)
        } != 0
        {
            return Err(format!("SO_BINDTODEVICE({vrf}) failed: {}", std::io::Error::last_os_error()));
        }
        let _ = enable_so_timestampns(s.as_raw_fd());
        veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
        s.bind(&SocketAddr::V4(SocketAddrV4::new(src_ip, 0)).into())
            .map_err(|e| format!("sbfd shared tx bind({src_ip}:0) failed: {e}"))?;
        Ok(s.into())
    })
}

/// P2-4: Sends a batch of S-BFD probes with per-packet `SO_MARK` cmsg via `sendmmsg(2)`.
#[cfg(target_os = "linux")]
pub fn send_sbfd_batch_marked(
    fd: std::os::unix::io::RawFd,
    items: &[([u8; SBFD_WIRE_LEN], SocketAddrV4, u32)],
) -> std::io::Result<usize> {
    if items.is_empty() {
        return Ok(0);
    }
    let n = items.len();
    let mut addrs: Vec<libc::sockaddr_in> = Vec::with_capacity(n);
    let mut iovs: Vec<libc::iovec> = Vec::with_capacity(n);
    let cmsg_len = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u32>() as u32) as usize };
    let mut cmsgs = vec![0u8; n * cmsg_len];
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(n);

    for (i, (wire, addr, mark)) in items.iter().enumerate() {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as _;
        sa.sin_port = addr.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
        addrs.push(sa);
        iovs.push(libc::iovec {
            iov_base: wire.as_ptr() as *mut _,
            iov_len: SBFD_WIRE_LEN,
        });
        let cptr = unsafe { cmsgs.as_mut_ptr().add(i * cmsg_len) };
        unsafe {
            let cm = cptr as *mut libc::cmsghdr;
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SO_MARK;
            (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cm) as *mut u32, *mark);
        }
    }
    for i in 0..n {
        let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
        m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut _;
        m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
        m.msg_hdr.msg_iov = &mut iovs[i];
        m.msg_hdr.msg_iovlen = 1;
        m.msg_hdr.msg_control = unsafe { cmsgs.as_mut_ptr().add(i * cmsg_len) as *mut _ };
        m.msg_hdr.msg_controllen = cmsg_len as _;
        msgs.push(m);
    }
    let rc = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), n as u32, 0) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Opens the VRF-bound S-BFD reflector socket inside `netns`.
#[cfg(target_os = "linux")]
pub fn open_sbfd_reflector_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    bind_ip: Ipv4Addr,
    port: u16,
    probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<std::net::UdpSocket, String> {
        use std::os::unix::io::AsRawFd;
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
        veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
        s.bind(&SocketAddr::V4(SocketAddrV4::new(bind_ip, port)).into())
            .map_err(|e| format!("sbfd bind({bind_ip}:{port}) failed: {e}"))?;
        Ok(s.into())
    })
}

/// Opens a pair of `SO_MARK`-tagged S-BFD TX sockets explicitly bound to `src_ip` (Mythos C2!).
#[cfg(target_os = "linux")]
pub fn open_sbfd_tx_pair_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    src_ip: Ipv4Addr,
    primary_mark: u32,
    backup_mark: u32,
    probe_dscp: u8,
) -> Result<(std::net::UdpSocket, std::net::UdpSocket), String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<_, String> {
        use std::os::unix::io::AsRawFd;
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
            let _ = enable_so_timestampns(s.as_raw_fd());
            veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
            // CRITICAL (Mythos C2): bind explicitly to overlay source IP inside VRF!
            s.bind(&SocketAddr::V4(SocketAddrV4::new(src_ip, 0)).into())
                .map_err(|e| format!("sbfd tx bind({src_ip}:0) failed: {e}"))?;
            Ok(s.into())
        };
        Ok((make(primary_mark)?, make(backup_mark)?))
    })
}

#[allow(dead_code)]
#[cfg(not(target_os = "linux"))]
pub fn enable_so_timestampns(_fd: i32) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn try_recv_udp_with_kernel_ts(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    let (n, src) = sock.recv_from(buf)?;
    Ok((n, src, veer_probe::clock::mono_raw_ns()))
}

#[cfg(not(target_os = "linux"))]
pub async fn recv_udp_with_kernel_ts(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    let (n, src) = sock.recv_from(buf).await?;
    Ok((n, src, veer_probe::clock::mono_raw_ns()))
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_shared_tx_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _src_ip: Ipv4Addr,
    _probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok(s.into())
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_reflector_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _bind_ip: Ipv4Addr,
    _port: u16,
    _probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok(s.into())
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_tx_pair_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _src_ip: Ipv4Addr,
    _primary_mark: u32,
    _backup_mark: u32,
    _probe_dscp: u8,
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
        assert!(!sm.should_failover(2200 * ms, 80 * ms, 300 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 1, 2100 * ms as i64), 2200 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 2, 2120 * ms as i64), 2220 * ms));
        assert!(!sm.should_failover(2400 * ms, 80 * ms, 300 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 3, 2300 * ms as i64), 2400 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 4, 2400 * ms as i64), 2490 * ms));
        assert_eq!(sm.next_failover_deadline_ns(60 * ms), Some(2460 * ms + 1));
        assert!(sm.should_failover(2500 * ms, 60 * ms, 300 * ms));
        // Backup at 2490ms is still alive under 300ms timeout at 2700ms!
        assert!(sm.should_failover(2700 * ms, 60 * ms, 300 * ms));
        // Backup at 2490ms is dead under 80ms timeout at 2700ms!
        assert!(!sm.should_failover(2700 * ms, 60 * ms, 80 * ms));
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

    #[test]
    fn sbfd_double_failure_does_not_trigger_failover() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
            sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
        }
        // Both primary (60ms) and backup (300ms) have expired at 2000ms.
        assert!(!sm.should_failover(2000 * ms, 60 * ms, 300 * ms));
        // Deadline is in the past; caller suppresses re-arming with last_eval_deadline_ns.
        assert_eq!(sm.next_failover_deadline_ns(60 * ms), Some(1170 * ms + 1));
    }

    #[test]
    fn sbfd_both_slots_dead_counter_edge_triggers_without_false_failover() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms));
        }
        // Dual timeout must not trigger failover and increments counter exactly once.
        assert!(!sm.should_failover(2000 * ms, 60 * ms, 300 * ms));
        assert!(sm.check_both_slots_dead(2000 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 1);
        assert!(!sm.check_both_slots_dead(2100 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 1);

        // Recovery on either slot clears the latched state so a later dual timeout increments again.
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 4, 2200 * ms as i64), 2220 * ms));
        assert!(!sm.check_both_slots_dead(2230 * ms, 60 * ms, 300 * ms));
        assert!(sm.check_both_slots_dead(3000 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 2);
    }
}
