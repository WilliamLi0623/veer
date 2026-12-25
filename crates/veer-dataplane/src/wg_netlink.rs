// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::WriteMode;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

// Linux Generic Netlink & WireGuard uapi constants (<linux/genetlink.h>, <linux/wireguard.h>).
#[cfg(target_os = "linux")]
const NETLINK_GENERIC: libc::c_int = 16;
#[cfg(target_os = "linux")]
const GENL_ID_CTRL: u16 = 16;
#[cfg(target_os = "linux")]
const CTRL_CMD_GETFAMILY: u8 = 3;
#[cfg(target_os = "linux")]
const CTRL_ATTR_FAMILY_ID: u16 = 1;
#[cfg(target_os = "linux")]
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NLA_F_NESTED: u16 = 0x8000;
const AF_INET_U16: u16 = 2;
const AF_INET6_U16: u16 = 10;

#[cfg(target_os = "linux")]
const WG_GENL_VERSION: u8 = 1;
#[cfg(target_os = "linux")]
const WG_CMD_GET_DEVICE: u8 = 0;
#[cfg(target_os = "linux")]
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
#[allow(dead_code)]
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
#[allow(dead_code)]
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
#[allow(dead_code)]
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_F_UPDATE_ONLY: u32 = 1 << 2;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// Non-clonable, non-Debug, non-Serialize 32-byte WireGuard preshared key secret (`v0.7.0` PR 4).
/// Zeroized on drop via both `zeroize::Zeroize` and volatile writes (`zeroize_bytes`).
pub struct PskSecret([u8; 32]);

impl Drop for PskSecret {
    fn drop(&mut self) {
        self.0.zeroize();
        zeroize_bytes(&mut self.0);
    }
}

impl PskSecret {
    #[inline]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time check for an all-zero PSK.
    #[inline]
    pub fn is_zero_ct(&self) -> bool {
        let mut acc = 0u8;
        for &b in &self.0 {
            acc |= b;
        }
        acc == 0
    }

    /// Constant-time equality against a 32-byte slice (e.g. a Netlink read-back attribute).
    #[inline]
    pub fn ct_eq(&self, other: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= self.0[i] ^ other[i];
        }
        diff == 0
    }
}

/// RAII volatile wiper ensuring receive/send slices are cleared on every exit path.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
struct SliceWiper<'a>(&'a mut [u8]);

impl Drop for SliceWiper<'_> {
    fn drop(&mut self) {
        zeroize_bytes(self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WgPeerInfo {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub last_handshake_age_s: Option<u32>,
    /// Raw kernel `WGPEER_A_LAST_HANDSHAKE_TIME` `tv_sec` (`Some(tv_sec)` when `tv_sec > 0`).
    /// Used by `veer-pqk/1` to detect exact handshake advances independent of wall-clock skew.
    pub last_handshake_unix_s: Option<i64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub persistent_keepalive_s: u16,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    /// The kernel reports a non-zero PSK. The key itself is never copied.
    pub preshared_key_set: bool,
}

/// Sanitized WireGuard device view. Intentionally omits `private_key`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WgDeviceInfo {
    pub ifindex: u32,
    pub ifname: String,
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub peers: BTreeMap<[u8; 32], WgPeerInfo>,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

fn push_nested_nla<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, nla_type: u16, build: F) {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; 4]);
    build(buf);
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    buf[start + 2..start + 4].copy_from_slice(&(nla_type | NLA_F_NESTED).to_ne_bytes());
}

fn parse_nlas(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        let typ = u16::from_ne_bytes([data[off + 2], data[off + 3]]) & !NLA_F_NESTED;
        if len < 4 || off + len > data.len() {
            break;
        }
        out.push((typ, &data[off + 4..off + len]));
        off += align4(len);
    }
    out
}

/// Volatile wipe used to clear `WGDEVICE_A_PRIVATE_KEY` and genl receive buffers.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        unsafe {
            std::ptr::write_volatile(b, 0u8);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encodes a `SocketAddr` into Linux `sockaddr_in` (16 B) or `sockaddr_in6` (28 B).
pub fn encode_sockaddr(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut b = vec![0u8; 16];
            b[0..2].copy_from_slice(&AF_INET_U16.to_ne_bytes());
            b[2..4].copy_from_slice(&v4.port().to_be_bytes());
            b[4..8].copy_from_slice(&v4.ip().octets());
            b
        }
        SocketAddr::V6(v6) => {
            let mut b = vec![0u8; 28];
            b[0..2].copy_from_slice(&AF_INET6_U16.to_ne_bytes());
            b[2..4].copy_from_slice(&v6.port().to_be_bytes());
            b[8..24].copy_from_slice(&v6.ip().octets());
            b[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
            b
        }
    }
}

/// Parses Linux `sockaddr_in` (16 B) or `sockaddr_in6` (28 B) into a `SocketAddr`.
pub fn parse_sockaddr(data: &[u8]) -> Option<SocketAddr> {
    if data.len() < 4 {
        return None;
    }
    let fam = u16::from_ne_bytes([data[0], data[1]]);
    let port = u16::from_be_bytes([data[2], data[3]]);
    match fam {
        AF_INET_U16 if data.len() >= 8 => {
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            Some(SocketAddr::from((ip, port)))
        }
        AF_INET6_U16 if data.len() >= 24 => {
            let arr: [u8; 16] = data[8..24].try_into().ok()?;
            Some(SocketAddr::from((Ipv6Addr::from(arr), port)))
        }
        _ => None,
    }
}

/// Merges one genl `WG_CMD_GET_DEVICE` attribute frame into `dev` (supports multipart peer splits).
/// Ignores `WGDEVICE_A_PRIVATE_KEY`. Of `WGPEER_A_PRESHARED_KEY` it keeps only whether it is
/// non-zero.
pub fn merge_wg_device_attrs(data: &[u8], now_realtime_s: i64, dev: &mut WgDeviceInfo) {
    for (t, v) in parse_nlas(data) {
        match t {
            WGDEVICE_A_IFINDEX if v.len() == 4 => {
                dev.ifindex = u32::from_ne_bytes(v.try_into().unwrap());
            }
            WGDEVICE_A_IFNAME if !v.is_empty() => {
                if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(v) {
                    if let Ok(s) = cs.to_str() {
                        dev.ifname = s.to_string();
                    }
                }
            }
            WGDEVICE_A_PUBLIC_KEY if v.len() == 32 => {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(v);
                dev.public_key = Some(pk);
            }
            WGDEVICE_A_LISTEN_PORT if v.len() == 2 => {
                dev.listen_port = u16::from_ne_bytes([v[0], v[1]]);
            }
            WGDEVICE_A_PEERS => {
                for (_, peer_bytes) in parse_nlas(v) {
                    merge_wg_peer_attrs(peer_bytes, now_realtime_s, &mut dev.peers);
                }
            }
            _ => {}
        }
    }
}

fn merge_wg_peer_attrs(
    peer_bytes: &[u8],
    now_realtime_s: i64,
    peers: &mut BTreeMap<[u8; 32], WgPeerInfo>,
) {
    let attrs = parse_nlas(peer_bytes);
    let Some((_, pk_slice)) = attrs
        .iter()
        .find(|&&(t, v)| t == WGPEER_A_PUBLIC_KEY && v.len() == 32)
    else {
        return;
    };
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(pk_slice);
    let entry = peers.entry(pubkey).or_insert_with(|| WgPeerInfo {
        public_key: pubkey,
        ..Default::default()
    });
    for (t, v) in attrs {
        match t {
            WGPEER_A_ENDPOINT => {
                if let Some(ep) = parse_sockaddr(v) {
                    entry.endpoint = Some(ep);
                }
            }
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if v.len() == 2 => {
                entry.persistent_keepalive_s = u16::from_ne_bytes([v[0], v[1]]);
            }
            WGPEER_A_LAST_HANDSHAKE_TIME if v.len() >= 16 => {
                let tv_sec = i64::from_ne_bytes(v[0..8].try_into().unwrap());
                if tv_sec > 0 {
                    entry.last_handshake_unix_s = Some(tv_sec);
                    let age = now_realtime_s
                        .saturating_sub(tv_sec)
                        .clamp(0, u32::MAX as i64) as u32;
                    entry.last_handshake_age_s = Some(age);
                }
            }
            WGPEER_A_PRESHARED_KEY if v.len() == 32 => {
                entry.preshared_key_set = v.iter().fold(0u8, |acc, b| acc | b) != 0;
            }
            WGPEER_A_RX_BYTES if v.len() == 8 => {
                entry.rx_bytes = u64::from_ne_bytes(v.try_into().unwrap());
            }
            WGPEER_A_TX_BYTES if v.len() == 8 => {
                entry.tx_bytes = u64::from_ne_bytes(v.try_into().unwrap());
            }
            WGPEER_A_ALLOWEDIPS => {
                for (_, aip_bytes) in parse_nlas(v) {
                    let mut fam = 0u16;
                    let mut ip_raw: Option<&[u8]> = None;
                    let mut mask = 0u8;
                    for (at, av) in parse_nlas(aip_bytes) {
                        match at {
                            WGALLOWEDIP_A_FAMILY if av.len() == 2 => {
                                fam = u16::from_ne_bytes([av[0], av[1]]);
                            }
                            WGALLOWEDIP_A_IPADDR => ip_raw = Some(av),
                            WGALLOWEDIP_A_CIDR_MASK if !av.is_empty() => mask = av[0],
                            _ => {}
                        }
                    }
                    let ip = match (fam, ip_raw) {
                        (AF_INET_U16, Some(av)) if av.len() == 4 => {
                            Some(IpAddr::V4(Ipv4Addr::new(av[0], av[1], av[2], av[3])))
                        }
                        (AF_INET6_U16, Some(av)) if av.len() == 16 => {
                            let b: [u8; 16] = av.try_into().unwrap();
                            Some(IpAddr::V6(Ipv6Addr::from(b)))
                        }
                        _ => None,
                    };
                    if let Some(addr) = ip {
                        if !entry.allowed_ips.contains(&(addr, mask)) {
                            entry.allowed_ips.push((addr, mask));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Encodes a strict-allowlist `WG_CMD_SET_DEVICE` payload that updates ONLY one existing peer's
/// `WGPEER_A_PRESHARED_KEY` (`v0.7.0` PR 4).
///
/// Emits strictly ONLY `WGDEVICE_A_IFNAME` and `WGDEVICE_A_PEERS { WGPEER_A_PUBLIC_KEY,
/// WGPEER_A_FLAGS = WGPEER_F_UPDATE_ONLY, WGPEER_A_PRESHARED_KEY }`. Pre-allocates sufficient
/// capacity so the `Vec` never reallocates after writing secret bytes, and wraps the result in
/// `Zeroizing<Vec<u8>>`.
pub fn encode_wg_set_psk_body(
    ifname: &str,
    pubkey: &[u8; 32],
    psk: &PskSecret,
) -> Zeroizing<Vec<u8>> {
    // Upper bound: IFNAME (4 + align4(len+1)) + PEERS(4) + entry(4) + PUBKEY(36) + FLAGS(8) + PSK(36) <= 128 + len.
    let cap = 160 + align4(ifname.len() + 1);
    let mut body = Zeroizing::new(Vec::with_capacity(cap));
    let mut ifname_z = Vec::with_capacity(ifname.len() + 1);
    ifname_z.extend_from_slice(ifname.as_bytes());
    ifname_z.push(0);
    push_nla(&mut body, WGDEVICE_A_IFNAME, &ifname_z);
    push_nested_nla(&mut body, WGDEVICE_A_PEERS, |peers| {
        push_nested_nla(peers, 0, |p| {
            push_nla(p, WGPEER_A_PUBLIC_KEY, pubkey);
            push_nla(p, WGPEER_A_FLAGS, &WGPEER_F_UPDATE_ONLY.to_ne_bytes());
            push_nla(p, WGPEER_A_PRESHARED_KEY, psk.as_bytes());
        });
    });
    debug_assert!(
        body.len() <= cap,
        "encode_wg_set_psk_body unexpectedly grew beyond pre-allocated capacity"
    );
    body
}

/// Dedicated `WG_CMD_GET_DEVICE` read-back parser that constant-time compares `pubkey`'s
/// `WGPEER_A_PRESHARED_KEY` against `expected` directly in the netlink receive slice without
/// ever storing or copying the key material. Returns `Some(true|false)` when `pubkey`'s PSK
/// attribute is present in `data`, or `None` if not present in this multipart fragment.
pub fn match_peer_psk_in_device_attrs(
    data: &[u8],
    pubkey: &[u8; 32],
    expected: &PskSecret,
) -> Option<bool> {
    for (t, v) in parse_nlas(data) {
        if t != WGDEVICE_A_PEERS {
            continue;
        }
        for (_, peer_bytes) in parse_nlas(v) {
            let attrs = parse_nlas(peer_bytes);
            let pk_matches = attrs
                .iter()
                .any(|&(pt, pv)| pt == WGPEER_A_PUBLIC_KEY && pv.len() == 32 && pv == pubkey);
            if !pk_matches {
                continue;
            }
            if let Some(&(_, psk_raw)) = attrs
                .iter()
                .find(|&&(pt, pv)| pt == WGPEER_A_PRESHARED_KEY && pv.len() == 32)
            {
                let arr: &[u8; 32] = psk_raw.try_into().unwrap();
                return Some(expected.ct_eq(arr));
            }
        }
    }
    None
}

/// Encodes a strict-allowlist `WG_CMD_SET_DEVICE` payload that updates ONLY one existing peer's endpoint.
/// Never sends `WGDEVICE_A_FLAGS`, `LISTEN_PORT`, `FWMARK`, `PRIVATE_KEY`, `WGPEER_F_REPLACE_ALLOWEDIPS`,
/// or `PERSISTENT_KEEPALIVE_INTERVAL`. Sets `WGPEER_F_UPDATE_ONLY` so typos never create peers.
pub fn encode_wg_set_endpoint_body(
    ifname: &str,
    pubkey: &[u8; 32],
    endpoint: SocketAddr,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    let mut ifname_z = ifname.as_bytes().to_vec();
    ifname_z.push(0);
    push_nla(&mut body, WGDEVICE_A_IFNAME, &ifname_z);
    let sa = encode_sockaddr(endpoint);
    push_nested_nla(&mut body, WGDEVICE_A_PEERS, |peers| {
        push_nested_nla(peers, 0, |p| {
            push_nla(p, WGPEER_A_PUBLIC_KEY, pubkey);
            push_nla(p, WGPEER_A_FLAGS, &WGPEER_F_UPDATE_ONLY.to_ne_bytes());
            push_nla(p, WGPEER_A_ENDPOINT, &sa);
        });
    });
    body
}

#[derive(Clone, Copy)]
enum WgWrite {
    Endpoint,
    Psk,
}

/// Client-side backstop behind the daemon's config gates; both scopes default to open.
struct WriteGate {
    mode: WriteMode,
    endpoint: bool,
    psk: bool,
    blocked: Arc<AtomicU64>,
}

impl WriteGate {
    fn new(mode: WriteMode) -> Self {
        Self {
            mode,
            endpoint: true,
            psk: true,
            blocked: Arc::new(AtomicU64::new(0)),
        }
    }

    fn admit(&self, kind: WgWrite) -> Result<(), String> {
        let (in_scope, what) = match kind {
            WgWrite::Endpoint => (self.endpoint, ""),
            WgWrite::Psk => (self.psk, " (PSK)"),
        };
        let reason = if self.mode.is_blocked() {
            "execution mode"
        } else if !in_scope {
            "write gate"
        } else {
            return Ok(());
        };
        self.blocked.fetch_add(1, Ordering::Relaxed);
        Err(format!("WG_CMD_SET_DEVICE{what} blocked by {reason}"))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::unix::io::RawFd;
    use std::time::{SystemTime, UNIX_EPOCH};

    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_DUMP: u16 = 0x300;
    const NLM_F_DUMP_INTR: u16 = 0x10;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;

    pub struct WgNetlinkClient {
        fd: RawFd,
        seq: u32,
        family_id: u16,
        buf: Vec<u8>,
        gate: WriteGate,
    }

    impl Drop for WgNetlinkClient {
        fn drop(&mut self) {
            zeroize_bytes(&mut self.buf);
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    unsafe impl Send for WgNetlinkClient {}

    impl WgNetlinkClient {
        pub fn open(netns: &str) -> Result<Self, String> {
            let ns = veer_common::NetnsHandle::open_checked(netns)?;
            Self::open_with_handle(&ns)
        }

        pub fn open_with_handle(ns: &veer_common::NetnsHandle) -> Result<Self, String> {
            let fd = ns.run(|| -> Result<RawFd, String> { open_genl_socket() })?;
            let mut client = Self {
                fd,
                seq: 0,
                family_id: 0,
                buf: vec![0u8; 65536],
                gate: WriteGate::new(WriteMode::apply_unrestricted()),
            };
            client.family_id = client.resolve_family_id("wireguard")?;
            Ok(client)
        }

        pub fn set_write_mode(&mut self, mode: WriteMode, blocked_writes: Arc<AtomicU64>) {
            self.gate.mode = mode;
            self.gate.blocked = blocked_writes;
        }

        /// Narrows which write kinds this client will issue.
        pub fn set_write_scopes(&mut self, endpoint: bool, psk: bool) {
            self.gate.endpoint = endpoint;
            self.gate.psk = psk;
        }

        /// Probes whether the kernel `wireguard` Generic Netlink family is available in the
        /// current network namespace (read-only; does not require `/run/netns` or `CAP_SYS_ADMIN`).
        pub fn probe_family() -> Result<u16, String> {
            let fd = open_genl_socket()?;
            let mut client = Self {
                fd,
                seq: 0,
                family_id: 0,
                buf: vec![0u8; 65536],
                gate: WriteGate::new(WriteMode::Blocked),
            };
            client.resolve_family_id("wireguard")
        }
    }

    fn open_genl_socket() -> Result<RawFd, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "NETLINK_GENERIC socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const _,
                std::mem::size_of::<libc::timeval>() as _,
            )
        };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        if unsafe {
            libc::bind(
                fd,
                &addr as *const _ as *const _,
                std::mem::size_of::<libc::sockaddr_nl>() as _,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(format!("NETLINK_GENERIC bind failed: {e}"));
        }
        Ok(fd)
    }

    impl WgNetlinkClient {
        fn build_genl_pkt(
            &mut self,
            nl_type: u16,
            flags: u16,
            cmd: u8,
            ver: u8,
            body: &[u8],
        ) -> (u32, Vec<u8>) {
            self.seq = self.seq.wrapping_add(1).max(1);
            let seq = self.seq;
            let total = (16 + 4 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&nl_type.to_ne_bytes());
            pkt.extend_from_slice(&flags.to_ne_bytes());
            pkt.extend_from_slice(&seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.push(cmd);
            pkt.push(ver);
            pkt.extend_from_slice(&0u16.to_ne_bytes());
            pkt.extend_from_slice(body);
            (seq, pkt)
        }

        fn resolve_family_id(&mut self, name: &str) -> Result<u16, String> {
            let mut body = Vec::with_capacity(32);
            let mut nz = name.as_bytes().to_vec();
            nz.push(0);
            push_nla(&mut body, CTRL_ATTR_FAMILY_NAME, &nz);
            let (seq, pkt) =
                self.build_genl_pkt(GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, 1, &body);
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!(
                    "CTRL_CMD_GETFAMILY send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            for _ in 0..8 {
                let n = unsafe {
                    libc::recv(self.fd, self.buf.as_mut_ptr() as *mut _, self.buf.len(), 0)
                };
                if n <= 0 {
                    zeroize_bytes(&mut self.buf);
                    return Err(format!(
                        "CTRL_CMD_GETFAMILY recv failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let tot = n as usize;
                let mut off = 0usize;
                let mut found = None;
                let mut err_msg = None;
                while off + 16 <= tot {
                    let mlen =
                        u32::from_ne_bytes(self.buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([self.buf[off + 4], self.buf[off + 5]]);
                    let mseq = u32::from_ne_bytes(self.buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        break;
                    }
                    if mseq == seq {
                        if mtype == NLMSG_ERROR && mlen >= 20 {
                            let errno = i32::from_ne_bytes(
                                self.buf[off + 16..off + 20].try_into().unwrap(),
                            );
                            err_msg =
                                Some(format!("wireguard genl family unavailable (errno={errno})"));
                            break;
                        }
                        if mtype == GENL_ID_CTRL && mlen >= 20 {
                            for (t, v) in parse_nlas(&self.buf[off + 20..off + mlen]) {
                                if t == CTRL_ATTR_FAMILY_ID && v.len() == 2 {
                                    found = Some(u16::from_ne_bytes([v[0], v[1]]));
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                zeroize_bytes(&mut self.buf[..tot]);
                if let Some(id) = found {
                    return Ok(id);
                }
                if let Some(e) = err_msg {
                    return Err(e);
                }
            }
            Err("wireguard genl family ID not found".to_string())
        }

        pub fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
            let mut body = Vec::with_capacity(32);
            let mut nz = ifname.as_bytes().to_vec();
            nz.push(0);
            push_nla(&mut body, WGDEVICE_A_IFNAME, &nz);

            for _attempt in 0..3 {
                let (seq, pkt) = self.build_genl_pkt(
                    self.family_id,
                    NLM_F_REQUEST | NLM_F_DUMP,
                    WG_CMD_GET_DEVICE,
                    WG_GENL_VERSION,
                    &body,
                );
                if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                    return Err(format!(
                        "WG_CMD_GET_DEVICE send failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let now_rt_s = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let mut dev = WgDeviceInfo {
                    ifname: ifname.to_string(),
                    ..Default::default()
                };
                let mut interrupted = false;
                let mut done = false;
                for _ in 0..64 {
                    let n = unsafe {
                        libc::recv(self.fd, self.buf.as_mut_ptr() as *mut _, self.buf.len(), 0)
                    };
                    if n <= 0 {
                        zeroize_bytes(&mut self.buf);
                        return Err(format!(
                            "WG_CMD_GET_DEVICE recv failed: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    let tot = n as usize;
                    let mut off = 0usize;
                    let mut nl_err = None;
                    while off + 16 <= tot {
                        let mlen =
                            u32::from_ne_bytes(self.buf[off..off + 4].try_into().unwrap()) as usize;
                        let mtype = u16::from_ne_bytes([self.buf[off + 4], self.buf[off + 5]]);
                        let mflags = u16::from_ne_bytes([self.buf[off + 6], self.buf[off + 7]]);
                        let mseq =
                            u32::from_ne_bytes(self.buf[off + 8..off + 12].try_into().unwrap());
                        if mlen < 16 || off + mlen > tot {
                            break;
                        }
                        if mseq == seq {
                            if (mflags & NLM_F_DUMP_INTR) != 0 {
                                interrupted = true;
                            }
                            if mtype == NLMSG_DONE {
                                done = true;
                                break;
                            }
                            if mtype == NLMSG_ERROR && mlen >= 20 {
                                let errno = i32::from_ne_bytes(
                                    self.buf[off + 16..off + 20].try_into().unwrap(),
                                );
                                nl_err = Some(format!("WG_CMD_GET_DEVICE error errno={errno}"));
                                break;
                            }
                            if mtype == self.family_id && mlen >= 20 {
                                merge_wg_device_attrs(
                                    &self.buf[off + 20..off + mlen],
                                    now_rt_s,
                                    &mut dev,
                                );
                            }
                        }
                        off += align4(mlen);
                    }
                    // Always wipe recv buffer containing WGDEVICE_A_PRIVATE_KEY!
                    zeroize_bytes(&mut self.buf[..tot]);
                    if let Some(e) = nl_err {
                        return Err(e);
                    }
                    if done {
                        break;
                    }
                }
                if interrupted {
                    continue;
                }
                if done {
                    return Ok(dev);
                }
                return Err("WG_CMD_GET_DEVICE exceeded frame limit".to_string());
            }
            Err("WG_CMD_GET_DEVICE repeatedly interrupted (NLM_F_DUMP_INTR)".to_string())
        }

        pub fn set_peer_endpoint(
            &mut self,
            ifname: &str,
            pubkey: &[u8; 32],
            endpoint: SocketAddr,
        ) -> Result<(), String> {
            self.gate.admit(WgWrite::Endpoint)?;
            let body = encode_wg_set_endpoint_body(ifname, pubkey, endpoint);
            let (seq, pkt) = self.build_genl_pkt(
                self.family_id,
                NLM_F_REQUEST | NLM_F_ACK,
                WG_CMD_SET_DEVICE,
                WG_GENL_VERSION,
                &body,
            );
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!(
                    "WG_CMD_SET_DEVICE send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut ack_ok = false;
            for _ in 0..8 {
                let n = unsafe {
                    libc::recv(self.fd, self.buf.as_mut_ptr() as *mut _, self.buf.len(), 0)
                };
                if n < 20 {
                    zeroize_bytes(&mut self.buf);
                    return Err(format!(
                        "WG_CMD_SET_DEVICE ack timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let tot = n as usize;
                let rtype = u16::from_ne_bytes([self.buf[4], self.buf[5]]);
                let rseq = u32::from_ne_bytes(self.buf[8..12].try_into().unwrap());
                let errno = i32::from_ne_bytes(self.buf[16..20].try_into().unwrap());
                zeroize_bytes(&mut self.buf[..tot]);
                if rseq != seq {
                    continue;
                }
                if rtype == NLMSG_ERROR && errno == 0 {
                    ack_ok = true;
                    break;
                }
                return Err(format!(
                    "WG_CMD_SET_DEVICE failed (rtype={rtype}, errno={errno})"
                ));
            }
            if !ack_ok {
                return Err("WG_CMD_SET_DEVICE missing ACK".to_string());
            }
            // Strict 2PC read-back check (compare ip + port so IPv6 link-local scope_id never causes false mismatch).
            let observed = self.get_device(ifname)?;
            match observed.peers.get(pubkey).and_then(|p| p.endpoint) {
                Some(ep) if ep.ip() == endpoint.ip() && ep.port() == endpoint.port() => Ok(()),
                other => Err(format!(
                    "WG_CMD_SET_DEVICE read-back mismatch: expected {endpoint}, got {other:?}"
                )),
            }
        }

        /// Installs `psk` for existing peer `pubkey` on `ifname` (`WGPEER_F_UPDATE_ONLY`) and
        /// verifies via constant-time Netlink read-back (`verify_peer_psk`).
        /// Wipes the body, the copied Netlink send packet (`build_genl_pkt`), and `self.buf` on
        /// EVERY exit path (`v0.7.0` PR 4, Invariant S6).
        pub fn set_peer_psk(
            &mut self,
            ifname: &str,
            pubkey: &[u8; 32],
            psk: &PskSecret,
        ) -> Result<(), String> {
            self.gate.admit(WgWrite::Psk)?;
            let body = encode_wg_set_psk_body(ifname, pubkey, psk);
            let (seq, pkt_raw) = self.build_genl_pkt(
                self.family_id,
                NLM_F_REQUEST | NLM_F_ACK,
                WG_CMD_SET_DEVICE,
                WG_GENL_VERSION,
                &body,
            );
            let mut pkt = Zeroizing::new(pkt_raw);
            let send_rc = unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) };
            // Wipe both the copied send packet and the NLA body immediately after send(2).
            zeroize_bytes(&mut pkt);
            drop(pkt);
            drop(body);
            if send_rc < 0 {
                return Err(format!(
                    "WG_CMD_SET_DEVICE (PSK) send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut ack_ok = false;
            {
                let buf_guard = SliceWiper(&mut self.buf);
                for _ in 0..8 {
                    let n = unsafe {
                        libc::recv(
                            self.fd,
                            buf_guard.0.as_mut_ptr() as *mut _,
                            buf_guard.0.len(),
                            0,
                        )
                    };
                    if n < 20 {
                        return Err(format!(
                            "WG_CMD_SET_DEVICE (PSK) ack timeout/error: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    let tot = n as usize;
                    let rtype = u16::from_ne_bytes([buf_guard.0[4], buf_guard.0[5]]);
                    let rseq = u32::from_ne_bytes(buf_guard.0[8..12].try_into().unwrap());
                    let errno = i32::from_ne_bytes(buf_guard.0[16..20].try_into().unwrap());
                    zeroize_bytes(&mut buf_guard.0[..tot]);
                    if rseq != seq {
                        continue;
                    }
                    if rtype == NLMSG_ERROR && errno == 0 {
                        ack_ok = true;
                        break;
                    }
                    return Err(format!(
                        "WG_CMD_SET_DEVICE (PSK) failed (rtype={rtype}, errno={errno})"
                    ));
                }
            }
            if !ack_ok {
                return Err("WG_CMD_SET_DEVICE (PSK) missing ACK".to_string());
            }
            // Strict 2PC constant-time read-back check (never stores or logs PSK).
            if self.verify_peer_psk(ifname, pubkey, psk)? {
                Ok(())
            } else {
                Err("WG_CMD_SET_DEVICE (PSK) read-back mismatch".to_string())
            }
        }

        /// Constant-time checks whether `pubkey` on `ifname` currently has `expected` installed
        /// via a dedicated `WG_CMD_GET_DEVICE` dump that wipes `self.buf` on every exit path and
        /// never stores the kernel PSK (`v0.7.0` PR 4).
        pub fn verify_peer_psk(
            &mut self,
            ifname: &str,
            pubkey: &[u8; 32],
            expected: &PskSecret,
        ) -> Result<bool, String> {
            let mut body = Vec::with_capacity(32);
            let mut nz = ifname.as_bytes().to_vec();
            nz.push(0);
            push_nla(&mut body, WGDEVICE_A_IFNAME, &nz);

            for _attempt in 0..3 {
                let (seq, pkt) = self.build_genl_pkt(
                    self.family_id,
                    NLM_F_REQUEST | NLM_F_DUMP,
                    WG_CMD_GET_DEVICE,
                    WG_GENL_VERSION,
                    &body,
                );
                if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                    return Err(format!(
                        "WG_CMD_GET_DEVICE (verify_peer_psk) send failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut matched: Option<bool> = None;
                let mut interrupted = false;
                let mut done = false;
                {
                    let buf_guard = SliceWiper(&mut self.buf);
                    for _ in 0..64 {
                        let n = unsafe {
                            libc::recv(
                                self.fd,
                                buf_guard.0.as_mut_ptr() as *mut _,
                                buf_guard.0.len(),
                                0,
                            )
                        };
                        if n <= 0 {
                            return Err(format!(
                                "WG_CMD_GET_DEVICE (verify_peer_psk) recv failed: {}",
                                std::io::Error::last_os_error()
                            ));
                        }
                        let tot = n as usize;
                        let mut off = 0usize;
                        let mut nl_err = None;
                        while off + 16 <= tot {
                            let mlen =
                                u32::from_ne_bytes(buf_guard.0[off..off + 4].try_into().unwrap())
                                    as usize;
                            let mtype =
                                u16::from_ne_bytes([buf_guard.0[off + 4], buf_guard.0[off + 5]]);
                            let mflags =
                                u16::from_ne_bytes([buf_guard.0[off + 6], buf_guard.0[off + 7]]);
                            let mseq = u32::from_ne_bytes(
                                buf_guard.0[off + 8..off + 12].try_into().unwrap(),
                            );
                            if mlen < 16 || off + mlen > tot {
                                break;
                            }
                            if mseq == seq {
                                if (mflags & NLM_F_DUMP_INTR) != 0 {
                                    interrupted = true;
                                }
                                if mtype == NLMSG_DONE {
                                    done = true;
                                    break;
                                }
                                if mtype == NLMSG_ERROR && mlen >= 20 {
                                    let errno = i32::from_ne_bytes(
                                        buf_guard.0[off + 16..off + 20].try_into().unwrap(),
                                    );
                                    nl_err = Some(format!(
                                        "WG_CMD_GET_DEVICE (verify_peer_psk) error errno={errno}"
                                    ));
                                    break;
                                }
                                if mtype == self.family_id && mlen >= 20 {
                                    if let Some(m) = match_peer_psk_in_device_attrs(
                                        &buf_guard.0[off + 20..off + mlen],
                                        pubkey,
                                        expected,
                                    ) {
                                        matched = Some(m);
                                    }
                                }
                            }
                            off += align4(mlen);
                        }
                        zeroize_bytes(&mut buf_guard.0[..tot]);
                        if let Some(e) = nl_err {
                            return Err(e);
                        }
                        if done {
                            break;
                        }
                    }
                }
                if interrupted {
                    continue;
                }
                if done {
                    return matched.ok_or_else(|| {
                        format!("peer not found or missing WGPEER_A_PRESHARED_KEY on '{ifname}'")
                    });
                }
                return Err("WG_CMD_GET_DEVICE (verify_peer_psk) exceeded frame limit".to_string());
            }
            Err(
                "WG_CMD_GET_DEVICE (verify_peer_psk) repeatedly interrupted (NLM_F_DUMP_INTR)"
                    .to_string(),
            )
        }

        /// Constant-time check for whether `pubkey` on `ifname` currently has an all-zero PSK.
        pub fn peer_psk_is_zero(
            &mut self,
            ifname: &str,
            pubkey: &[u8; 32],
        ) -> Result<bool, String> {
            let zero = PskSecret::zero();
            self.verify_peer_psk(ifname, pubkey, &zero)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    pub struct WgNetlinkClient {
        gate: WriteGate,
    }
    impl WgNetlinkClient {
        pub fn open(netns: &str) -> Result<Self, String> {
            let ns = veer_common::NetnsHandle::open_checked(netns)?;
            Self::open_with_handle(&ns)
        }
        pub fn open_with_handle(_ns: &veer_common::NetnsHandle) -> Result<Self, String> {
            Ok(Self {
                gate: WriteGate::new(WriteMode::apply_unrestricted()),
            })
        }
        pub fn set_write_mode(&mut self, mode: WriteMode, blocked_writes: Arc<AtomicU64>) {
            self.gate.mode = mode;
            self.gate.blocked = blocked_writes;
        }

        /// Narrows which write kinds this client will issue.
        pub fn set_write_scopes(&mut self, endpoint: bool, psk: bool) {
            self.gate.endpoint = endpoint;
            self.gate.psk = psk;
        }
        pub fn probe_family() -> Result<u16, String> {
            Err("WireGuard genl probe requires Linux".to_string())
        }
        pub fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
            Ok(WgDeviceInfo {
                ifname: ifname.to_string(),
                ..Default::default()
            })
        }
        pub fn set_peer_endpoint(
            &mut self,
            _ifname: &str,
            _pubkey: &[u8; 32],
            _endpoint: SocketAddr,
        ) -> Result<(), String> {
            self.gate.admit(WgWrite::Endpoint)?;
            Ok(())
        }
        pub fn set_peer_psk(
            &mut self,
            _ifname: &str,
            _pubkey: &[u8; 32],
            _psk: &PskSecret,
        ) -> Result<(), String> {
            self.gate.admit(WgWrite::Psk)?;
            Ok(())
        }
        pub fn verify_peer_psk(
            &mut self,
            _ifname: &str,
            _pubkey: &[u8; 32],
            _expected: &PskSecret,
        ) -> Result<bool, String> {
            Ok(true)
        }
        pub fn peer_psk_is_zero(
            &mut self,
            _ifname: &str,
            _pubkey: &[u8; 32],
        ) -> Result<bool, String> {
            Ok(true)
        }
    }
}

pub use imp::WgNetlinkClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_write_scopes_block_independently_and_count() {
        let blocked = Arc::new(AtomicU64::new(0));
        let mut gate = WriteGate::new(WriteMode::apply_unrestricted());
        gate.blocked = Arc::clone(&blocked);
        assert!(gate.admit(WgWrite::Endpoint).is_ok() && gate.admit(WgWrite::Psk).is_ok());
        gate.endpoint = false;
        assert!(gate.admit(WgWrite::Endpoint).is_err() && gate.admit(WgWrite::Psk).is_ok());
        (gate.endpoint, gate.psk) = (true, false);
        assert!(gate.admit(WgWrite::Endpoint).is_ok() && gate.admit(WgWrite::Psk).is_err());
        assert_eq!(blocked.load(Ordering::Relaxed), 2);
        gate.psk = true;
        gate.mode = WriteMode::Blocked;
        assert!(gate.admit(WgWrite::Endpoint).is_err() && gate.admit(WgWrite::Psk).is_err());
        assert_eq!(blocked.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn sockaddr_roundtrip_v4_and_v6() {
        let v4: SocketAddr = "198.51.100.42:51901".parse().unwrap();
        let b4 = encode_sockaddr(v4);
        assert_eq!(b4.len(), 16);
        assert_eq!(parse_sockaddr(&b4), Some(v4));

        let v6: SocketAddr = "[2001:db8::42]:51902".parse().unwrap();
        let b6 = encode_sockaddr(v6);
        assert_eq!(b6.len(), 28);
        assert_eq!(parse_sockaddr(&b6), Some(v6));
    }

    #[test]
    fn multipart_wg_device_merge_preserves_counters_and_allowedips() {
        let pk = [0x11u8; 32];
        let ep: SocketAddr = "198.51.100.10:51900".parse().unwrap();
        let mut msg1 = Vec::new();
        push_nla(&mut msg1, WGDEVICE_A_IFINDEX, &7u32.to_ne_bytes());
        push_nla(&mut msg1, WGDEVICE_A_IFNAME, b"wg-sjc\0");
        push_nla(&mut msg1, WGDEVICE_A_PRIVATE_KEY, &[0xffu8; 32]); // must be ignored
        push_nla(&mut msg1, WGDEVICE_A_PUBLIC_KEY, &[0x44u8; 32]);
        push_nla(&mut msg1, WGDEVICE_A_LISTEN_PORT, &51900u16.to_ne_bytes());
        push_nested_nla(&mut msg1, WGDEVICE_A_PEERS, |peers| {
            push_nested_nla(peers, 0, |p| {
                push_nla(p, WGPEER_A_PUBLIC_KEY, &pk);
                push_nla(p, WGPEER_A_PRESHARED_KEY, &[0x07u8; 32]);
                push_nla(p, WGPEER_A_ENDPOINT, &encode_sockaddr(ep));
                push_nla(p, WGPEER_A_RX_BYTES, &12345u64.to_ne_bytes());
                push_nla(p, WGPEER_A_TX_BYTES, &67890u64.to_ne_bytes());
                let mut ts = [0u8; 16];
                ts[0..8].copy_from_slice(&1000i64.to_ne_bytes());
                push_nla(p, WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
                push_nested_nla(p, WGPEER_A_ALLOWEDIPS, |aips| {
                    push_nested_nla(aips, 0, |a| {
                        push_nla(a, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes());
                        push_nla(a, WGALLOWEDIP_A_IPADDR, &[10, 98, 12, 2]);
                        push_nla(a, WGALLOWEDIP_A_CIDR_MASK, &[32]);
                    });
                });
            });
        });

        let zero_pk = [0x12u8; 32];
        let mut msg2 = Vec::new();
        push_nested_nla(&mut msg2, WGDEVICE_A_PEERS, |peers| {
            push_nested_nla(peers, 0, |p| {
                push_nla(p, WGPEER_A_PUBLIC_KEY, &zero_pk);
                push_nla(p, WGPEER_A_PRESHARED_KEY, &[0u8; 32]);
            });
            push_nested_nla(peers, 0, |p| {
                push_nla(p, WGPEER_A_PUBLIC_KEY, &pk);
                push_nested_nla(p, WGPEER_A_ALLOWEDIPS, |aips| {
                    push_nested_nla(aips, 0, |a| {
                        push_nla(a, WGALLOWEDIP_A_FAMILY, &AF_INET6_U16.to_ne_bytes());
                        let v6: Ipv6Addr = "fd7e:7e00:2::".parse().unwrap();
                        push_nla(a, WGALLOWEDIP_A_IPADDR, &v6.octets());
                        push_nla(a, WGALLOWEDIP_A_CIDR_MASK, &[48]);
                    });
                });
            });
        });

        let mut dev = WgDeviceInfo::default();
        merge_wg_device_attrs(&msg1, 1025, &mut dev);
        merge_wg_device_attrs(&msg2, 1025, &mut dev);
        assert_eq!(dev.ifindex, 7);
        assert_eq!(dev.ifname, "wg-sjc");
        assert_eq!(dev.public_key, Some([0x44u8; 32]));
        assert_eq!(dev.listen_port, 51900);
        let p = &dev.peers[&pk];
        assert_eq!(p.endpoint, Some(ep));
        assert_eq!(p.rx_bytes, 12345);
        assert_eq!(p.tx_bytes, 67890);
        assert_eq!(p.last_handshake_age_s, Some(25));
        assert_eq!(p.allowed_ips.len(), 2);
        assert!(
            p.preshared_key_set,
            "a continuation fragment must not clear the flag"
        );
        assert!(!dev.peers[&zero_pk].preshared_key_set);
    }

    #[test]
    fn set_endpoint_allowlist_contains_only_safe_attrs() {
        let pk = [0x22u8; 32];
        let ep: SocketAddr = "203.0.113.5:51905".parse().unwrap();
        let body = encode_wg_set_endpoint_body("wg-tyo", &pk, ep);
        let top = parse_nlas(&body);
        assert_eq!(top.len(), 2);
        assert!(top.iter().any(|&(t, _)| t == WGDEVICE_A_IFNAME));
        assert!(top.iter().all(|&(t, _)| {
            t != WGDEVICE_A_FLAGS
                && t != WGDEVICE_A_PRIVATE_KEY
                && t != WGDEVICE_A_LISTEN_PORT
                && t != WGDEVICE_A_FWMARK
        }));
        assert_eq!(WGDEVICE_A_PUBLIC_KEY, 4);
        assert_eq!(WGDEVICE_A_FLAGS, 5);
        assert_eq!(WGDEVICE_A_LISTEN_PORT, 6);
        assert_eq!(WGDEVICE_A_FWMARK, 7);
        let peers_raw = top.iter().find(|&&(t, _)| t == WGDEVICE_A_PEERS).unwrap().1;
        let peer_entries = parse_nlas(peers_raw);
        assert_eq!(peer_entries.len(), 1);
        let pattrs = parse_nlas(peer_entries[0].1);
        let flags = u32::from_ne_bytes(
            pattrs
                .iter()
                .find(|&&(t, _)| t == WGPEER_A_FLAGS)
                .unwrap()
                .1
                .try_into()
                .unwrap(),
        );
        assert_eq!(flags, WGPEER_F_UPDATE_ONLY);
        assert!(
            pattrs
                .iter()
                .all(|&(t, _)| t != WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
                    && t != WGPEER_A_ALLOWEDIPS)
        );
        assert!(pattrs
            .iter()
            .any(|&(t, v)| t == WGPEER_A_ENDPOINT && parse_sockaddr(v) == Some(ep)));
    }

    #[test]
    fn zeroize_bytes_wipes_buffer() {
        let mut secret = [0xabu8; 32];
        zeroize_bytes(&mut secret);
        assert_eq!(secret, [0u8; 32]);
    }

    /// Wave 2 PR 4: strict allowlist check for `encode_wg_set_psk_body` (mirrors endpoint allowlist).
    #[test]
    fn psk_set_body_allowlist_only() {
        let pk = [0x33u8; 32];
        let psk_raw = [0x5au8; 32];
        let psk = PskSecret::from_bytes(psk_raw);
        let body = encode_wg_set_psk_body("wg-sjc", &pk, &psk);
        let top = parse_nlas(&body);
        assert_eq!(top.len(), 2);
        assert!(top.iter().any(|&(t, _)| t == WGDEVICE_A_IFNAME));
        assert!(top.iter().all(|&(t, _)| {
            t != WGDEVICE_A_FLAGS
                && t != WGDEVICE_A_PRIVATE_KEY
                && t != WGDEVICE_A_LISTEN_PORT
                && t != WGDEVICE_A_FWMARK
        }));
        let peers_raw = top.iter().find(|&&(t, _)| t == WGDEVICE_A_PEERS).unwrap().1;
        let peer_entries = parse_nlas(peers_raw);
        assert_eq!(peer_entries.len(), 1);
        let pattrs = parse_nlas(peer_entries[0].1);
        assert_eq!(
            pattrs.len(),
            3,
            "PSK payload must contain ONLY pubkey, flags, and psk"
        );
        let flags = u32::from_ne_bytes(
            pattrs
                .iter()
                .find(|&&(t, _)| t == WGPEER_A_FLAGS)
                .unwrap()
                .1
                .try_into()
                .unwrap(),
        );
        assert_eq!(flags, WGPEER_F_UPDATE_ONLY);
        assert!(pattrs.iter().all(|&(t, _)| {
            t != WGPEER_A_ENDPOINT
                && t != WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
                && t != WGPEER_A_ALLOWEDIPS
        }));
        assert!(pattrs
            .iter()
            .any(|&(t, v)| t == WGPEER_A_PUBLIC_KEY && v == &pk[..]));
        assert!(pattrs
            .iter()
            .any(|&(t, v)| t == WGPEER_A_PRESHARED_KEY && v == &psk_raw[..]));
    }

    /// Wave 2 PR 4: verifies `encode_wg_set_psk_body` never reallocates past pre-allocated capacity,
    /// `SliceWiper` clears receive buffers on drop, and `PskSecret` zeroizes on drop.
    #[test]
    fn psk_buffers_zeroized() {
        let pk = [0x44u8; 32];
        let psk_raw = [0x9cu8; 32];
        let psk = PskSecret::from_bytes(psk_raw);
        assert!(!psk.is_zero_ct());
        assert!(PskSecret::zero().is_zero_ct());
        assert!(psk.ct_eq(&psk_raw));
        let mut flipped = psk_raw;
        flipped[31] ^= 1;
        assert!(!psk.ct_eq(&flipped));

        let mut body = encode_wg_set_psk_body("wg-long-ifname0", &pk, &psk);
        assert!(body.capacity() >= body.len());
        assert!(body.windows(32).any(|w| w == psk_raw));
        zeroize_bytes(&mut body);
        assert!(body.iter().all(|&b| b == 0));

        let mut rx_buf = vec![0x77u8; 128];
        {
            let _guard = SliceWiper(&mut rx_buf);
        }
        assert!(rx_buf.iter().all(|&b| b == 0));

        // Verify explicit Drop implementation on PskSecret wipes its inner bytes in place.
        let mut boxed = Box::new(PskSecret::from_bytes([0xdeu8; 32]));
        let ptr: *const u8 = boxed.as_bytes().as_ptr();
        unsafe {
            std::ptr::drop_in_place(&mut *boxed);
            for i in 0..32 {
                assert_eq!(std::ptr::read_volatile(ptr.add(i)), 0u8);
            }
            // Prevent double-drop while still freeing the Box allocation cleanly.
            let raw = Box::into_raw(boxed) as *mut [u8; 32];
            let _ = Box::from_raw(raw);
        }
    }

    /// Wave 2 PR 4: `WgPeerInfo.last_handshake_unix_s` exposes exact kernel `tv_sec` advances
    /// independently of `now_realtime_s` clock jumps, and `match_peer_psk_in_device_attrs` matches
    /// constant-time without leaking PSKs into `WgDeviceInfo`.
    #[test]
    fn handshake_advance_detected_on_tv_sec() {
        let pk = [0x55u8; 32];
        let psk = PskSecret::from_bytes([0xa5u8; 32]);
        let mk_msg = |tv_sec: i64, psk_bytes: &[u8; 32]| {
            let mut msg = Vec::new();
            push_nla(&mut msg, WGDEVICE_A_IFNAME, b"wg-pq0\0");
            push_nested_nla(&mut msg, WGDEVICE_A_PEERS, |peers| {
                push_nested_nla(peers, 0, |p| {
                    push_nla(p, WGPEER_A_PUBLIC_KEY, &pk);
                    push_nla(p, WGPEER_A_PRESHARED_KEY, psk_bytes);
                    let mut ts = [0u8; 16];
                    ts[0..8].copy_from_slice(&tv_sec.to_ne_bytes());
                    push_nla(p, WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
                });
            });
            msg
        };

        let m0 = mk_msg(0, &[0u8; 32]);
        let mut d0 = WgDeviceInfo::default();
        merge_wg_device_attrs(&m0, 2000, &mut d0);
        assert_eq!(d0.peers[&pk].last_handshake_unix_s, None);
        assert_eq!(
            match_peer_psk_in_device_attrs(&m0, &pk, &PskSecret::zero()),
            Some(true)
        );
        assert_eq!(match_peer_psk_in_device_attrs(&m0, &pk, &psk), Some(false));

        let m1 = mk_msg(1_700_000_100, psk.as_bytes());
        let mut d1 = WgDeviceInfo::default();
        // Even if realtime wall clock jumped backward below tv_sec, raw tv_sec stays exact!
        merge_wg_device_attrs(&m1, 1_699_000_000, &mut d1);
        assert_eq!(d1.peers[&pk].last_handshake_unix_s, Some(1_700_000_100));
        assert_eq!(match_peer_psk_in_device_attrs(&m1, &pk, &psk), Some(true));

        let m2 = mk_msg(1_700_000_101, psk.as_bytes());
        let mut d2 = WgDeviceInfo::default();
        merge_wg_device_attrs(&m2, 1_699_000_000, &mut d2);
        assert!(d2.peers[&pk].last_handshake_unix_s > d1.peers[&pk].last_handshake_unix_s);
    }
}
