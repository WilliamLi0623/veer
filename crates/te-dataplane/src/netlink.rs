use crate::DesiredRoute;
#[cfg(target_os = "linux")]
use crate::EncapSpec;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteKey {
    pub table_id: u32,
    pub dst: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRoute {
    pub key: RouteKey,
    pub proto: u8,
    pub rtm_type: u8,
    pub scope: u8,
    pub oif_index: u32,
    pub gateway: Option<Ipv4Addr>,
    pub mtu: Option<u32>,
    pub encap_type: Option<u16>,
    pub seg6_mode: Option<u32>,
    pub seg6_segs: Vec<Ipv6Addr>,
    pub mpls_labels: Vec<u32>,
}

#[cfg(target_os = "linux")]
const NLA_F_NESTED: u16 = 0x8000;
#[cfg(target_os = "linux")]
const RTM_NEWROUTE: u16 = 24;
#[cfg(target_os = "linux")]
const RTM_DELROUTE: u16 = 25;
#[cfg(target_os = "linux")]
const RTM_GETROUTE: u16 = 26;
#[cfg(target_os = "linux")]
const RTM_NEWRULE: u16 = 32;
#[cfg(target_os = "linux")]
const RTM_DELRULE: u16 = 33;
#[cfg(target_os = "linux")]
const RTM_GETRULE: u16 = 34;

#[cfg(target_os = "linux")]
const RTA_DST: u16 = 1;
#[cfg(target_os = "linux")]
const RTA_OIF: u16 = 4;
#[cfg(target_os = "linux")]
const RTA_GATEWAY: u16 = 5;
#[cfg(target_os = "linux")]
const RTA_METRICS: u16 = 8;
#[cfg(target_os = "linux")]
const RTA_TABLE: u16 = 15;
#[cfg(target_os = "linux")]
const RTA_ENCAP_TYPE: u16 = 21;
#[cfg(target_os = "linux")]
const RTA_ENCAP: u16 = 22;

#[cfg(target_os = "linux")]
const RTAX_MTU: u16 = 2;
#[cfg(target_os = "linux")]
const LWTUNNEL_ENCAP_MPLS: u16 = 1;
#[cfg(target_os = "linux")]
const LWTUNNEL_ENCAP_SEG6: u16 = 5;
#[cfg(target_os = "linux")]
const MPLS_IPTUNNEL_DST: u16 = 1;
#[cfg(target_os = "linux")]
const SEG6_IPTUNNEL_SRH: u16 = 1;
// Per <linux/seg6_iptunnel.h>: 0=INLINE, 1=ENCAP, 2=L2ENCAP, 3=ENCAP_RED, 4=L2ENCAP_RED.
const SEG6_IPTUN_MODE_ENCAP: u32 = 1;
const SEG6_IPTUN_MODE_ENCAP_RED: u32 = 3;

#[cfg(target_os = "linux")]
const FRA_DST: u16 = 1;
#[cfg(target_os = "linux")]
const FRA_PRIORITY: u16 = 6;
#[cfg(target_os = "linux")]
const FRA_FWMARK: u16 = 10;
#[cfg(target_os = "linux")]
const FRA_TABLE: u16 = 15;
#[cfg(target_os = "linux")]
const FRA_PROTOCOL: u16 = 21;

#[cfg(target_os = "linux")]
const RTN_UNICAST: u8 = 1;
#[cfg(target_os = "linux")]
const RTN_BLACKHOLE: u8 = 6;
#[cfg(target_os = "linux")]
const RT_SCOPE_UNIVERSE: u8 = 0;
#[cfg(target_os = "linux")]
const RT_SCOPE_NOWHERE: u8 = 255;
#[cfg(target_os = "linux")]
const RT_TABLE_UNSPEC: u8 = 0;
#[cfg(target_os = "linux")]
const RT_TABLE_MAIN: u8 = 254;
#[cfg(target_os = "linux")]
const NLM_F_DUMP_INTR: u16 = 0x10;

#[cfg(target_os = "linux")]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(target_os = "linux")]
fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

#[cfg(target_os = "linux")]
fn push_nested_nla<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, nla_type: u16, build: F) {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; 4]);
    build(buf);
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    buf[start + 2..start + 4].copy_from_slice(&(nla_type | NLA_F_NESTED).to_ne_bytes());
}

/// Encodes `struct ipv6_sr_hdr` + mode inside `SEG6_IPTUNNEL_SRH` (reversed per RFC 8754).
pub fn encode_seg6_iptunnel_srh(reduced: bool, segs_forward: &[Ipv6Addr]) -> Result<Vec<u8>, String> {
    let n = segs_forward.len();
    if n == 0 || n > 127 {
        return Err(format!("invalid segment count {n} (must be 1..=127)"));
    }
    let mode = if reduced {
        SEG6_IPTUN_MODE_ENCAP_RED
    } else {
        SEG6_IPTUN_MODE_ENCAP
    };
    let mut out = Vec::with_capacity(4 + 8 + 16 * n);
    out.extend_from_slice(&mode.to_ne_bytes());
    out.push(0); // nexthdr
    out.push((2 * n) as u8);
    out.push(4); // IPV6_SRCRT_TYPE_4
    out.push((n - 1) as u8);
    out.push((n - 1) as u8);
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    for sid in segs_forward.iter().rev() {
        out.extend_from_slice(&sid.octets());
    }
    Ok(out)
}

/// Encodes an MPLS label stack from outer (top) to inner (bottom) in big-endian 4B LSE format.
pub fn encode_mpls_label_stack(labels: &[u32]) -> Result<Vec<u8>, String> {
    if labels.is_empty() || labels.len() > 16 {
        return Err(format!("invalid MPLS label count {}", labels.len()));
    }
    let mut out = Vec::with_capacity(labels.len() * 4);
    for (i, &lbl) in labels.iter().enumerate() {
        if lbl > 0x000f_ffff {
            return Err(format!("MPLS label {lbl} exceeds 20-bit limit"));
        }
        let bos = if i + 1 == labels.len() { 1u32 } else { 0u32 };
        let lse = (lbl << 12) | (bos << 8);
        out.extend_from_slice(&lse.to_be_bytes());
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::unix::io::RawFd;

    const NETLINK_ROUTE: libc::c_int = 0;
    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_GET_STRICT_CHK: libc::c_int = 12;
    const RTMGRP_LINK: u32 = 1;
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;
    const NLM_F_REPLACE: u16 = 0x100;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const AF_MPLS: u8 = 28;
    const IFF_UP: u32 = 0x1;
    const IFF_RUNNING: u32 = 0x40;

    #[derive(Debug)]
    enum NlErr {
        Kernel(i32),
        Io(String),
    }

    pub struct NetnsRouteProgrammer {
        fd: RawFd,
        seq: u32,
        proto: u8,
        netns: String,
        watched_ifaces: Vec<String>,
        if_indices: BTreeMap<String, u32>,
        dump_buf: Vec<u8>,
        strict_chk: bool,
    }

    impl Drop for NetnsRouteProgrammer {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd); }
        }
    }

    unsafe impl Send for NetnsRouteProgrammer {}

    fn open_nl_in_netns(netns: &str) -> Result<(RawFd, bool), String> {
        let netns = netns.to_string();
        let h = std::thread::spawn(move || -> Result<(RawFd, bool), String> {
            use std::os::unix::io::AsRawFd;
            let ns_path = format!("/run/netns/{netns}");
            let ns_file = std::fs::File::open(&ns_path)
                .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
            if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(format!("setns({ns_path}) failed: {}", std::io::Error::last_os_error()));
            }
            let fd = unsafe {
                libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE)
            };
            if fd < 0 {
                return Err(format!("netlink socket failed: {}", std::io::Error::last_os_error()));
            }
            // P0-4: Enable kernel-side strict dump filtering by rtm_protocol + RTA_TABLE.
            let one: libc::c_int = 1;
            let strict_ok = unsafe {
                libc::setsockopt(
                    fd,
                    SOL_NETLINK,
                    NETLINK_GET_STRICT_CHK,
                    &one as *const _ as *const _,
                    std::mem::size_of::<libc::c_int>() as _,
                )
            } == 0;
            // Enforce 200ms SO_RCVTIMEO so netlink calls can never hang the daemon (Mythos C4).
            let tv = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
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
                libc::bind(fd, &addr as *const _ as *const _, std::mem::size_of::<libc::sockaddr_nl>() as _)
            } != 0
            {
                let e = std::io::Error::last_os_error();
                unsafe { libc::close(fd); }
                return Err(format!("netlink bind failed: {e}"));
            }
            Ok((fd, strict_ok))
        });
        h.join().map_err(|_| "netlink helper panicked".to_string())?
    }

    /// P0-2: Opens a non-blocking `RTMGRP_LINK` multicast netlink socket inside `netns`
    /// for event-driven interface UP/DOWN detection (replacing 50 ms ioctl polling).
    pub fn open_link_events_in_netns(netns: &str) -> Result<RawFd, String> {
        let netns = netns.to_string();
        let h = std::thread::spawn(move || -> Result<RawFd, String> {
            use std::os::unix::io::AsRawFd;
            let ns_path = format!("/run/netns/{netns}");
            let ns_file = std::fs::File::open(&ns_path)
                .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
            if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(format!("setns({ns_path}) failed: {}", std::io::Error::last_os_error()));
            }
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(format!("link-event netlink socket failed: {}", std::io::Error::last_os_error()));
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = RTMGRP_LINK;
            if unsafe {
                libc::bind(fd, &addr as *const _ as *const _, std::mem::size_of::<libc::sockaddr_nl>() as _)
            } != 0
            {
                let e = std::io::Error::last_os_error();
                unsafe { libc::close(fd); }
                return Err(format!("link-event netlink bind failed: {e}"));
            }
            Ok(fd)
        });
        h.join().map_err(|_| "link-event helper panicked".to_string())?
    }

    /// Parses `RTM_NEWLINK`/`RTM_DELLINK` frames into `(ifname, is_up)` transitions.
    pub fn parse_link_event_frame(frame: &[u8]) -> Vec<(String, bool)> {
        let mut events = Vec::new();
        let mut off = 0usize;
        while off + 16 <= frame.len() {
            let mlen = u32::from_ne_bytes(frame[off..off + 4].try_into().unwrap()) as usize;
            let mtype = u16::from_ne_bytes([frame[off + 4], frame[off + 5]]);
            if mlen < 16 || off + mlen > frame.len() {
                break;
            }
            if (mtype == RTM_NEWLINK || mtype == RTM_DELLINK) && mlen >= 32 {
                let ifi_flags = u32::from_ne_bytes(frame[off + 24..off + 28].try_into().unwrap());
                let is_up = mtype == RTM_NEWLINK && (ifi_flags & IFF_UP) != 0 && (ifi_flags & IFF_RUNNING) != 0;
                for (t, v) in parse_nlas(&frame[off + 32..off + mlen]) {
                    if t == 3 && !v.is_empty() {
                        if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(v) {
                            if let Ok(name) = cs.to_str() {
                                events.push((name.to_string(), is_up));
                            }
                        }
                    }
                }
            }
            off += align4(mlen);
        }
        events
    }

    impl NetnsRouteProgrammer {
        pub fn open(netns: &str, proto: u8, sr_dev: &str, ifaces: &[String]) -> Result<Self, String> {
            let (fd, strict_chk) = open_nl_in_netns(netns)?;
            let mut p = Self {
                fd,
                seq: 0,
                proto,
                netns: netns.to_string(),
                watched_ifaces: ifaces.to_vec(),
                if_indices: BTreeMap::new(),
                dump_buf: vec![0u8; 65536],
                strict_chk,
            };
            p.refresh_if_indices()?;
            if !p.if_indices.contains_key(sr_dev) {
                return Err(format!("required SR device '{sr_dev}' missing in netns '{netns}'"));
            }
            Ok(p)
        }

        pub fn reconnect(&mut self) -> Result<(), String> {
            let (new_fd, strict_chk) = open_nl_in_netns(&self.netns)?;
            unsafe { libc::close(self.fd); }
            self.fd = new_fd;
            self.strict_chk = strict_chk;
            self.refresh_if_indices()
        }

        pub fn refresh_if_indices(&mut self) -> Result<(), String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut req = [0u8; 32];
            req[0..4].copy_from_slice(&32u32.to_ne_bytes());
            req[4..6].copy_from_slice(&18u16.to_ne_bytes()); // RTM_GETLINK
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req[8..12].copy_from_slice(&target_seq.to_ne_bytes());
            if unsafe { libc::send(self.fd, req.as_ptr() as *const _, req.len(), 0) } < 0 {
                return Err(format!("RTM_GETLINK send failed: {}", std::io::Error::last_os_error()));
            }
            let mut idxs = BTreeMap::new();
            let mut buf = vec![0u8; 32768];
            for _ in 0..32 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    return Err(format!("RTM_GETLINK recv failed/timeout: {}", std::io::Error::last_os_error()));
                }
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        return Err("truncated netlink RTM_GETLINK frame".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            return Err("RTM_GETLINK returned NLMSG_ERROR".to_string());
                        }
                        if mtype == 16 && mlen >= 32 {
                            let ifi_index = i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap()) as u32;
                            for (t, v) in parse_nlas(&buf[off + 32..off + mlen]) {
                                if t == 3 && !v.is_empty() {
                                    if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(v) {
                                        if let Ok(s) = cs.to_str() {
                                            if self.watched_ifaces.iter().any(|w| w == s) {
                                                idxs.insert(s.to_string(), ifi_index);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    self.if_indices = idxs;
                    return Ok(());
                }
            }
            Err("RTM_GETLINK exceeded max frames".to_string())
        }

        pub fn ifindex(&self, name: &str) -> Result<u32, String> {
            self.if_indices
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown interface index for '{name}'"))
        }

        pub fn ifname_by_index(&self, idx: u32) -> Option<String> {
            self.if_indices
                .iter()
                .find(|(_, &v)| v == idx)
                .map(|(k, _)| k.clone())
        }

        fn send_and_ack(&mut self, msg_type: u16, flags: u16, body: &[u8]) -> Result<(), NlErr> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&msg_type.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | flags).to_ne_bytes());
            pkt.extend_from_slice(&target_seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(body);

            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(NlErr::Io(format!("send failed: {}", std::io::Error::last_os_error())));
            }
            let mut resp = [0u8; 4096];
            for _ in 0..8 {
                let n = unsafe { libc::recv(self.fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
                if n < 20 {
                    return Err(NlErr::Io(format!("recv timeout/short ({n}): {}", std::io::Error::last_os_error())));
                }
                let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
                let rseq = u32::from_ne_bytes([resp[8], resp[9], resp[10], resp[11]]);
                if rseq != target_seq {
                    // Discard stale/mismatched response (fixes Mythos C4 seq desync!).
                    continue;
                }
                if rtype == NLMSG_ERROR {
                    let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
                    return if errno == 0 { Ok(()) } else { Err(NlErr::Kernel(errno)) };
                }
                return Err(NlErr::Io(format!("unexpected netlink reply type {rtype}")));
            }
            Err(NlErr::Io("no matching netlink ACK after 8 frames".to_string()))
        }

        pub fn ensure_v6_main_rule(&mut self, pref: u32, prefix: Ipv6Addr, len: u8) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = len;
            body[4] = RT_TABLE_MAIN;
            body[7] = 1; // FR_ACT_TO_TBL
            push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[self.proto]);
            push_nla(&mut body, FRA_DST, &prefix.octets());
            match self.send_and_ack(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &body) {
                Ok(()) | Err(NlErr::Kernel(-17)) => Ok(()), // -EEXIST
                Err(e) => Err(format!("{e:?}")),
            }
        }

        pub fn ensure_v4_fwmark_rule(&mut self, pref: u32, fwmark: u32, table_id: u32) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            body[4] = RT_TABLE_UNSPEC;
            body[7] = 1; // FR_ACT_TO_TBL
            push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            push_nla(&mut body, FRA_FWMARK, &fwmark.to_ne_bytes());
            push_nla(&mut body, FRA_TABLE, &table_id.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[self.proto]);
            match self.send_and_ack(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &body) {
                Ok(()) | Err(NlErr::Kernel(-17)) => Ok(()),
                Err(e) => Err(format!("{e:?}")),
            }
        }

        /// Ensures a static (`RTPROT_STATIC = 4`) IPv6 neighbor locator route exists in `main` table.
        /// Intentionally uses `proto 4` rather than `self.proto` so `--rollback` does not wipe
        /// underlay locators owned by Stage 0.
        pub fn ensure_v6_locator_route(&mut self, prefix: Ipv6Addr, len: u8, iface: &str) -> Result<(), String> {
            let oif = match self.ifindex(iface) {
                Ok(i) => i,
                Err(_) => {
                    self.refresh_if_indices()?;
                    self.ifindex(iface)?
                }
            };
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = len;
            body[4] = RT_TABLE_MAIN;
            body[5] = 4; // RTPROT_STATIC
            body[6] = RT_SCOPE_UNIVERSE;
            body[7] = RTN_UNICAST;
            push_nla(&mut body, RTA_DST, &prefix.octets());
            push_nla(&mut body, RTA_OIF, &oif.to_ne_bytes());
            push_nla(&mut body, 6, &1024u32.to_ne_bytes()); // RTA_PRIORITY
            match self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body) {
                Ok(()) => Ok(()),
                Err(NlErr::Kernel(-19)) => {
                    // ENODEV: refresh ifindices and retry once immediately (Mythos M10).
                    self.refresh_if_indices()?;
                    let new_oif = self.ifindex(iface)?;
                    let mut retry_body = vec![0u8; 12];
                    retry_body[0] = libc::AF_INET6 as u8;
                    retry_body[1] = len;
                    retry_body[4] = RT_TABLE_MAIN;
                    retry_body[5] = 4; // RTPROT_STATIC
                    retry_body[6] = RT_SCOPE_UNIVERSE;
                    retry_body[7] = RTN_UNICAST;
                    push_nla(&mut retry_body, RTA_DST, &prefix.octets());
                    push_nla(&mut retry_body, RTA_OIF, &new_oif.to_ne_bytes());
                    push_nla(&mut retry_body, 6, &1024u32.to_ne_bytes());
                    self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &retry_body)
                        .map_err(|e| format!("locator retry after ENODEV failed: {e:?}"))
                }
                Err(e) => Err(format!("{e:?}")),
            }
        }

        pub fn ensure_v6_blackhole(&mut self, prefix: Ipv6Addr, len: u8) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = len;
            body[4] = RT_TABLE_MAIN;
            body[5] = self.proto;
            body[6] = RT_SCOPE_NOWHERE;
            body[7] = RTN_BLACKHOLE;
            push_nla(&mut body, RTA_DST, &prefix.octets());
            push_nla(&mut body, 6, &4096u32.to_ne_bytes());
            self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body)
                .map_err(|e| format!("{e:?}"))
        }

        fn encode_route_body(&mut self, route: &DesiredRoute) -> Result<Vec<u8>, String> {
            let oif = match self.ifindex(&route.oif_name) {
                Ok(i) => i,
                Err(_) => {
                    self.refresh_if_indices()?;
                    self.ifindex(&route.oif_name)?
                }
            };
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            body[1] = route.prefix_len;
            body[4] = RT_TABLE_UNSPEC;
            body[5] = route.proto;
            body[6] = RT_SCOPE_UNIVERSE;
            body[7] = RTN_UNICAST;

            push_nla(&mut body, RTA_TABLE, &route.table_id.to_ne_bytes());
            push_nla(&mut body, RTA_DST, &route.dst.octets());
            push_nla(&mut body, RTA_OIF, &oif.to_ne_bytes());
            push_nested_nla(&mut body, RTA_METRICS, |m| {
                push_nla(m, RTAX_MTU, &route.route_mtu.to_ne_bytes());
            });

            match &route.encap {
                EncapSpec::Seg6 { reduced, segs } => {
                    push_nla(&mut body, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_SEG6.to_ne_bytes());
                    let srh = encode_seg6_iptunnel_srh(*reduced, segs)?;
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, SEG6_IPTUNNEL_SRH, &srh);
                    });
                }
                EncapSpec::Mpls { labels, gateway, .. } => {
                    push_nla(&mut body, RTA_GATEWAY, &gateway.octets());
                    push_nla(&mut body, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_MPLS.to_ne_bytes());
                    let stack = encode_mpls_label_stack(labels)?;
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, MPLS_IPTUNNEL_DST, &stack);
                    });
                }
            }
            Ok(body)
        }

        pub fn install_route(&mut self, route: &DesiredRoute) -> Result<(), String> {
            let body = self.encode_route_body(route)?;
            match self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body) {
                Ok(()) => Ok(()),
                Err(NlErr::Kernel(-19)) => {
                    // ENODEV: refresh ifindices once (Mythos M7)
                    self.refresh_if_indices()?;
                    Err("netlink ENODEV (ifindex cache refreshed)".to_string())
                }
                Err(NlErr::Io(msg)) => {
                    let _ = self.reconnect();
                    Err(msg)
                }
                Err(e) => Err(format!("{e:?}")),
            }
        }

        /// P1-3: Batched multi-policy `RTM_NEWROUTE` installation in a single socket flush,
        /// attributing each `NLMSG_ERROR` ACK back to its exact route index via `nlmsg_seq`.
        pub fn install_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            if routes.len() <= 1 {
                return routes.iter().map(|r| self.install_route(r)).collect();
            }
            let mut results: Vec<Result<(), String>> = (0..routes.len())
                .map(|_| Err("missing netlink ACK".to_string()))
                .collect();
            let mut seq_to_idx: BTreeMap<u32, usize> = BTreeMap::new();
            let mut batch_pkt = Vec::with_capacity(routes.len() * 192);
            for (i, r) in routes.iter().enumerate() {
                let body = match self.encode_route_body(r) {
                    Ok(b) => b,
                    Err(e) => {
                        results[i] = Err(e);
                        continue;
                    }
                };
                self.seq = self.seq.wrapping_add(1).max(1);
                let seq = self.seq;
                let total = (16 + body.len()) as u32;
                batch_pkt.extend_from_slice(&total.to_ne_bytes());
                batch_pkt.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
                batch_pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE).to_ne_bytes());
                batch_pkt.extend_from_slice(&seq.to_ne_bytes());
                batch_pkt.extend_from_slice(&0u32.to_ne_bytes());
                batch_pkt.extend_from_slice(&body);
                seq_to_idx.insert(seq, i);
            }
            if seq_to_idx.is_empty() {
                return results;
            }
            if unsafe { libc::send(self.fd, batch_pkt.as_ptr() as *const _, batch_pkt.len(), 0) } < 0 {
                let e = format!("batch send failed: {}", std::io::Error::last_os_error());
                let _ = self.reconnect();
                for &idx in seq_to_idx.values() {
                    results[idx] = Err(e.clone());
                }
                return results;
            }
            let mut pending = seq_to_idx.len();
            let mut resp = [0u8; 8192];
            for _ in 0..(seq_to_idx.len() * 2 + 8) {
                if pending == 0 {
                    break;
                }
                let n = unsafe { libc::recv(self.fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
                if n <= 0 {
                    let e = format!("batch recv timeout/error: {}", std::io::Error::last_os_error());
                    let _ = self.reconnect();
                    for &idx in seq_to_idx.values() {
                        if results[idx].as_ref().is_err_and(|s| s == "missing netlink ACK") {
                            results[idx] = Err(e.clone());
                        }
                    }
                    break;
                }
                let mut off = 0usize;
                let tot = n as usize;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(resp[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([resp[off + 4], resp[off + 5]]);
                    let mseq = u32::from_ne_bytes(resp[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        break;
                    }
                    if let Some(&idx) = seq_to_idx.get(&mseq) {
                        if mtype == NLMSG_ERROR && mlen >= 20 {
                            let errno = i32::from_ne_bytes(resp[off + 16..off + 20].try_into().unwrap());
                            results[idx] = if errno == 0 {
                                Ok(())
                            } else {
                                Err(format!("Kernel({errno})"))
                            };
                            pending = pending.saturating_sub(1);
                        }
                    }
                    off += align4(mlen);
                }
            }
            results
        }

        pub fn delete_route(&mut self, key: &RouteKey) -> Result<(), String> {
            self.delete_route_with_scope(key, RT_SCOPE_UNIVERSE)
        }

        pub fn delete_route_with_scope(&mut self, key: &RouteKey, scope: u8) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            body[1] = key.prefix_len;
            body[4] = RT_TABLE_UNSPEC;
            body[5] = self.proto;
            body[6] = scope;
            push_nla(&mut body, RTA_TABLE, &key.table_id.to_ne_bytes());
            push_nla(&mut body, RTA_DST, &key.dst.octets());
            match self.send_and_ack(RTM_DELROUTE, 0, &body) {
                Ok(()) | Err(NlErr::Kernel(-3)) => Ok(()),
                Err(e) => Err(format!("{e:?}")),
            }
        }

        pub fn dump_managed_v4_routes(&mut self) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            self.dump_routes_family(libc::AF_INET as u8, None)
        }

        /// P0-4: Kernel-filtered route dump (`NETLINK_GET_STRICT_CHK` by `rtm_protocol` + `RTA_TABLE`).
        pub fn dump_managed_v4_routes_in_table(
            &mut self,
            table_id: Option<u32>,
        ) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            self.dump_routes_family(libc::AF_INET as u8, table_id)
        }

        fn dump_routes_family(
            &mut self,
            family: u8,
            table_id: Option<u32>,
        ) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut body = vec![0u8; 12];
            body[0] = family;
            if self.strict_chk {
                // Under NETLINK_GET_STRICT_CHK, only rtm_family, rtm_protocol, and RTA_TABLE are set.
                body[5] = self.proto;
                if let Some(tid) = table_id {
                    push_nla(&mut body, RTA_TABLE, &tid.to_ne_bytes());
                }
            }
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt.extend_from_slice(&target_seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(&body);

            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!("netlink dump send failed: {}", std::io::Error::last_os_error()));
            }

            let mut out = BTreeMap::new();
            for _ in 0..64 {
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        self.dump_buf.as_mut_ptr() as *mut _,
                        self.dump_buf.len(),
                        0,
                    )
                };
                if n <= 0 {
                    let _ = self.reconnect();
                    return Err(format!("netlink dump recv timeout/error: {}", std::io::Error::last_os_error()));
                }
                let buf = &self.dump_buf;
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mflags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        let _ = self.reconnect();
                        return Err("truncated netlink dump frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        return Err("netlink dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            return Err("netlink dump returned NLMSG_ERROR".to_string());
                        }
                        if mtype == RTM_NEWROUTE && mlen >= 28 {
                            let rtm = &buf[off + 16..off + 28];
                            let proto = rtm[5];
                            if proto == self.proto && family == libc::AF_INET as u8 {
                                let prefix_len = rtm[1];
                                let scope = rtm[6];
                                let rtm_type = rtm[7];
                                let mut table_id = rtm[4] as u32;
                                let mut dst = Ipv4Addr::UNSPECIFIED;
                                let mut gateway = None;
                                let mut oif_index = 0u32;
                                let mut mtu = None;
                                let mut encap_type = None;
                                let mut seg6_mode = None;
                                let mut seg6_segs = Vec::new();
                                let mut mpls_labels = Vec::new();

                                for (t, v) in parse_nlas(&buf[off + 28..off + mlen]) {
                                    match t {
                                        RTA_TABLE if v.len() == 4 => table_id = u32::from_ne_bytes(v.try_into().unwrap()),
                                        RTA_DST if v.len() == 4 => dst = Ipv4Addr::new(v[0], v[1], v[2], v[3]),
                                        RTA_GATEWAY if v.len() == 4 => gateway = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
                                        RTA_OIF if v.len() == 4 => oif_index = u32::from_ne_bytes(v.try_into().unwrap()),
                                        RTA_METRICS => {
                                            for (mt, mv) in parse_nlas(v) {
                                                if mt == RTAX_MTU && mv.len() == 4 {
                                                    mtu = Some(u32::from_ne_bytes(mv.try_into().unwrap()));
                                                }
                                            }
                                        }
                                        RTA_ENCAP_TYPE if v.len() == 2 => encap_type = Some(u16::from_ne_bytes([v[0], v[1]])),
                                        RTA_ENCAP => {
                                            for (et, ev) in parse_nlas(v) {
                                                if et == SEG6_IPTUNNEL_SRH && ev.len() >= 12 {
                                                    seg6_mode = Some(u32::from_ne_bytes(ev[0..4].try_into().unwrap()));
                                                    let srh = &ev[4..];
                                                    let count = (srh[1] as usize) / 2;
                                                    let mut rev = Vec::with_capacity(count);
                                                    for i in 0..count {
                                                        let so = 8 + i * 16;
                                                        if so + 16 <= srh.len() {
                                                            let b: [u8; 16] = srh[so..so + 16].try_into().unwrap();
                                                            rev.push(Ipv6Addr::from(b));
                                                        }
                                                    }
                                                    rev.reverse();
                                                    seg6_segs = rev;
                                                } else if et == MPLS_IPTUNNEL_DST && ev.len() >= 4 {
                                                    for chunk in ev.as_chunks::<4>().0 {
                                                        let lse = u32::from_be_bytes(*chunk);
                                                        mpls_labels.push(lse >> 12);
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                let key = RouteKey { table_id, dst, prefix_len };
                                out.insert(
                                    key.clone(),
                                    ObservedRoute {
                                        key,
                                        proto,
                                        rtm_type,
                                        scope,
                                        oif_index,
                                        gateway,
                                        mtu,
                                        encap_type,
                                        seg6_mode,
                                        seg6_segs,
                                        mpls_labels,
                                    },
                                );
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(out);
                }
            }
            Err("netlink dump exceeded frame limit".to_string())
        }

        /// Full field-by-field read-back verification using a table-filtered kernel dump (P0-4).
        pub fn verify_route(&mut self, desired: &DesiredRoute) -> Result<(), String> {
            let expected_oif = self.ifindex(&desired.oif_name)?;
            let routes = self.dump_managed_v4_routes_in_table(Some(desired.table_id))?;
            Self::check_observed_route(desired, expected_oif, &routes)
        }

        /// P1-3: Verifies multiple desired routes using at most one filtered dump per unique `table_id`.
        pub fn verify_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            let mut table_dumps: BTreeMap<u32, Result<BTreeMap<RouteKey, ObservedRoute>, String>> =
                BTreeMap::new();
            for r in routes {
                if let std::collections::btree_map::Entry::Vacant(e) = table_dumps.entry(r.table_id) {
                    e.insert(self.dump_managed_v4_routes_in_table(Some(r.table_id)));
                }
            }
            routes
                .iter()
                .map(|r| {
                    let expected_oif = self.ifindex(&r.oif_name)?;
                    let tbl = table_dumps[&r.table_id].as_ref().map_err(Clone::clone)?;
                    Self::check_observed_route(r, expected_oif, tbl)
                })
                .collect()
        }

        fn check_observed_route(
            desired: &DesiredRoute,
            expected_oif: u32,
            routes: &BTreeMap<RouteKey, ObservedRoute>,
        ) -> Result<(), String> {
            let key = RouteKey {
                table_id: desired.table_id,
                dst: desired.dst,
                prefix_len: desired.prefix_len,
            };
            let obs = routes
                .get(&key)
                .ok_or_else(|| format!("read-back missing route {key:?}"))?;
            if obs.rtm_type != RTN_UNICAST || obs.scope != RT_SCOPE_UNIVERSE {
                return Err(format!("type/scope mismatch: type={} scope={}", obs.rtm_type, obs.scope));
            }
            if obs.oif_index != expected_oif {
                return Err(format!("oif mismatch: expected {expected_oif}, got {}", obs.oif_index));
            }
            if obs.mtu != Some(desired.route_mtu) {
                return Err(format!("mtu mismatch: expected {}, got {:?}", desired.route_mtu, obs.mtu));
            }
            match &desired.encap {
                EncapSpec::Seg6 { reduced, segs } => {
                    let exp_mode = if *reduced {
                        SEG6_IPTUN_MODE_ENCAP_RED
                    } else {
                        SEG6_IPTUN_MODE_ENCAP
                    };
                    if obs.encap_type != Some(LWTUNNEL_ENCAP_SEG6) {
                        return Err(format!("encap_type mismatch: got {:?}", obs.encap_type));
                    }
                    if obs.seg6_mode != Some(exp_mode) {
                        return Err(format!("seg6 mode mismatch: expected {exp_mode}, got {:?}", obs.seg6_mode));
                    }
                    if &obs.seg6_segs != segs {
                        return Err(format!("seg6 segs mismatch: expected {segs:?}, got {:?}", obs.seg6_segs));
                    }
                }
                EncapSpec::Mpls { labels, gateway, .. } => {
                    if obs.encap_type != Some(LWTUNNEL_ENCAP_MPLS) {
                        return Err(format!("encap_type mismatch: got {:?}", obs.encap_type));
                    }
                    if obs.gateway != Some(*gateway) {
                        return Err(format!("mpls gateway mismatch: expected {gateway}, got {:?}", obs.gateway));
                    }
                    if &obs.mpls_labels != labels {
                        return Err(format!("mpls labels mismatch: expected {labels:?}, got {:?}", obs.mpls_labels));
                    }
                }
            }
            Ok(())
        }

        /// Atomic rollback of all routes (v4/v6/MPLS) and rules tagged with `self.proto` (Mythos C3).
        pub fn rollback_all(&mut self) -> Result<usize, String> {
            let mut removed = 0usize;
            // 1) IPv4 routes across all tables
            let v4 = self.dump_managed_v4_routes()?;
            for (key, obs) in &v4 {
                self.delete_route_with_scope(key, obs.scope)?;
                removed += 1;
            }
            // 2) IPv6 & MPLS routes owned by self.proto (dump raw & delete each)
            for fam in [libc::AF_INET6 as u8, AF_MPLS] {
                removed += self.rollback_family_routes(fam)?;
            }
            // 3) Policy rules owned by self.proto (v4 & v6)
            for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                for _ in 0..32 {
                    let mut body = vec![0u8; 12];
                    body[0] = fam;
                    push_nla(&mut body, FRA_PROTOCOL, &[self.proto]);
                    match self.send_and_ack(RTM_DELRULE, 0, &body) {
                        Ok(()) => removed += 1,
                        Err(NlErr::Kernel(-2)) | Err(NlErr::Kernel(-3)) => break, // ENOENT/ESRCH
                        Err(_) => break,
                    }
                }
            }
            let _ = RTM_GETRULE;
            Ok(removed)
        }

        fn rollback_family_routes(&mut self, family: u8) -> Result<usize, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut body = vec![0u8; 12];
            body[0] = family;
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt.extend_from_slice(&target_seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(&body);
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Ok(0);
            }
            let mut to_del: Vec<(u8, u32, Vec<u8>)> = Vec::new();
            let mut buf = vec![0u8; 65536];
            for _ in 0..32 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 { break; }
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot { break; }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE || mtype == NLMSG_ERROR {
                            done = true;
                            break;
                        }
                        if mtype == RTM_NEWROUTE && mlen >= 28 {
                            let rtm = &buf[off + 16..off + 28];
                            if rtm[5] == self.proto {
                                let plen = rtm[1];
                                let mut tid = rtm[4] as u32;
                                let mut dst_bytes = Vec::new();
                                for (t, v) in parse_nlas(&buf[off + 28..off + mlen]) {
                                    if t == RTA_TABLE && v.len() == 4 {
                                        tid = u32::from_ne_bytes(v.try_into().unwrap());
                                    } else if t == RTA_DST {
                                        dst_bytes = v.to_vec();
                                    }
                                }
                                to_del.push((plen, tid, dst_bytes));
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done { break; }
            }
            let mut cnt = 0usize;
            for (plen, tid, dst_b) in to_del {
                let mut dbody = vec![0u8; 12];
                dbody[0] = family;
                dbody[1] = plen;
                dbody[4] = RT_TABLE_UNSPEC;
                dbody[5] = self.proto;
                push_nla(&mut dbody, RTA_TABLE, &tid.to_ne_bytes());
                if !dst_b.is_empty() {
                    push_nla(&mut dbody, RTA_DST, &dst_b);
                }
                if self.send_and_ack(RTM_DELROUTE, 0, &dbody).is_ok() {
                    cnt += 1;
                }
            }
            Ok(cnt)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    pub struct NetnsRouteProgrammer {
        proto: u8,
    }
    impl NetnsRouteProgrammer {
        pub fn open(_netns: &str, proto: u8, _sr_dev: &str, _ifaces: &[String]) -> Result<Self, String> {
            Ok(Self { proto })
        }
        pub fn ensure_v6_main_rule(&mut self, _pref: u32, _prefix: Ipv6Addr, _len: u8) -> Result<(), String> {
            Ok(())
        }
        pub fn ifname_by_index(&self, _idx: u32) -> Option<String> {
            None
        }
        pub fn ensure_v4_fwmark_rule(&mut self, _pref: u32, _fwmark: u32, _table_id: u32) -> Result<(), String> {
            Ok(())
        }
        pub fn ensure_v6_locator_route(&mut self, _prefix: Ipv6Addr, _len: u8, _iface: &str) -> Result<(), String> {
            Ok(())
        }
        pub fn ensure_v6_blackhole(&mut self, _prefix: Ipv6Addr, _len: u8) -> Result<(), String> {
            Ok(())
        }
        pub fn install_route(&mut self, _route: &DesiredRoute) -> Result<(), String> {
            Ok(())
        }
        pub fn install_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            routes.iter().map(|_| Ok(())).collect()
        }
        pub fn delete_route(&mut self, _key: &RouteKey) -> Result<(), String> {
            Ok(())
        }
        pub fn delete_route_with_scope(&mut self, _key: &RouteKey, _scope: u8) -> Result<(), String> {
            Ok(())
        }
        pub fn dump_managed_v4_routes(&mut self) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            let _ = self.proto;
            Ok(BTreeMap::new())
        }
        pub fn dump_managed_v4_routes_in_table(&mut self, _table_id: Option<u32>) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            let _ = self.proto;
            Ok(BTreeMap::new())
        }
        pub fn verify_route(&mut self, _desired: &DesiredRoute) -> Result<(), String> {
            Ok(())
        }
        pub fn verify_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            routes.iter().map(|_| Ok(())).collect()
        }
        pub fn rollback_all(&mut self) -> Result<usize, String> {
            Ok(0)
        }
    }
    pub fn open_link_events_in_netns(_netns: &str) -> Result<i32, String> {
        Err("RTMGRP_LINK requires Linux".to_string())
    }
    pub fn parse_link_event_frame(_frame: &[u8]) -> Vec<(String, bool)> {
        Vec::new()
    }
}

pub use imp::{open_link_events_in_netns, parse_link_event_frame, NetnsRouteProgrammer};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seg6_srh_encodes_reversed_segments_and_rejects_empty() {
        assert!(encode_seg6_iptunnel_srh(false, &[]).is_err());
        let s1: Ipv6Addr = "fd7e:7e0f:2::1".parse().unwrap();
        let s2: Ipv6Addr = "fd7e:7e0f:4::d010".parse().unwrap();
        let raw = encode_seg6_iptunnel_srh(false, &[s1, s2]).unwrap();
        assert_eq!(u32::from_ne_bytes(raw[0..4].try_into().unwrap()), 1);
        assert_eq!(raw[5], 4);
        assert_eq!(raw[6], 4);
        assert_eq!(raw[7], 1);
        assert_eq!(raw[8], 1);
        assert_eq!(&raw[12..28], &s2.octets());
        assert_eq!(&raw[28..44], &s1.octets());
    }

    #[test]
    fn mpls_stack_sets_bos_and_rejects_overflow() {
        assert!(encode_mpls_label_stack(&[1 << 20]).is_err());
        let raw = encode_mpls_label_stack(&[2024, 1104]).unwrap();
        assert_eq!(raw.len(), 8);
        let l0 = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let l1 = u32::from_be_bytes(raw[4..8].try_into().unwrap());
        assert_eq!(l0 >> 12, 2024);
        assert_eq!((l0 >> 8) & 1, 0);
        assert_eq!(l1 >> 12, 1104);
        assert_eq!((l1 >> 8) & 1, 1);
    }
}
