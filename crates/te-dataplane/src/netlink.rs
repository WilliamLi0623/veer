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
    pub oif_index: u32,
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
const RTA_ENCAP: u16 = 22;
#[cfg(target_os = "linux")]
const RTA_ENCAP_TYPE: u16 = 21;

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

/// Encodes `struct ipv6_sr_hdr` + mode inside `SEG6_IPTUNNEL_SRH` (segments reversed per RFC 8754).
pub fn encode_seg6_iptunnel_srh(reduced: bool, segs_forward: &[Ipv6Addr]) -> Vec<u8> {
    let n = segs_forward.len();
    let mode = if reduced {
        SEG6_IPTUN_MODE_ENCAP_RED
    } else {
        SEG6_IPTUN_MODE_ENCAP
    };
    let mut out = Vec::with_capacity(4 + 8 + 16 * n);
    out.extend_from_slice(&mode.to_ne_bytes());
    out.push(0); // nexthdr
    out.push((2 * n) as u8); // hdrlen in 8-byte units excluding first 8 bytes
    out.push(4); // IPV6_SRCRT_TYPE_4
    out.push((n - 1) as u8); // segments_left
    out.push((n - 1) as u8); // first_segment
    out.push(0); // flags
    out.extend_from_slice(&0u16.to_be_bytes()); // tag
    for sid in segs_forward.iter().rev() {
        out.extend_from_slice(&sid.octets());
    }
    out
}

/// Encodes an MPLS label stack from outer (top) to inner (bottom) in big-endian 4B LSE format.
pub fn encode_mpls_label_stack(labels: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(labels.len() * 4);
    for (i, &lbl) in labels.iter().enumerate() {
        let bos = if i + 1 == labels.len() { 1u32 } else { 0u32 };
        let lse = (lbl << 12) | (bos << 8);
        out.extend_from_slice(&lse.to_be_bytes());
    }
    out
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
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;
    const NLM_F_REPLACE: u16 = 0x100;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;

    pub struct NetnsRouteProgrammer {
        fd: RawFd,
        seq: u32,
        proto: u8,
        if_indices: BTreeMap<String, u32>,
    }

    impl Drop for NetnsRouteProgrammer {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    unsafe impl Send for NetnsRouteProgrammer {}

    impl NetnsRouteProgrammer {
        /// Opens a netlink route socket INSIDE `netns` via a dedicated helper thread.
        pub fn open(netns: &str, proto: u8, ifaces: &[String]) -> Result<Self, String> {
            let netns = netns.to_string();
            let ifaces = ifaces.to_vec();
            let handle = std::thread::spawn(move || -> Result<(RawFd, BTreeMap<String, u32>), String> {
                use std::os::unix::io::AsRawFd;
                let ns_path = format!("/run/netns/{netns}");
                let ns_file = std::fs::File::open(&ns_path)
                    .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
                let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
                if rc != 0 {
                    return Err(format!("setns({ns_path}) failed: {}", std::io::Error::last_os_error()));
                }
                let fd = unsafe {
                    libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE)
                };
                if fd < 0 {
                    return Err(format!("netlink socket failed: {}", std::io::Error::last_os_error()));
                }
                let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
                addr.nl_family = libc::AF_NETLINK as _;
                let rc = unsafe {
                    libc::bind(
                        fd,
                        &addr as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    let e = std::io::Error::last_os_error();
                    unsafe { libc::close(fd) };
                    return Err(format!("netlink bind failed: {e}"));
                }
                let mut idxs = BTreeMap::new();
                // Query (ifname -> ifindex) directly via RTM_GETLINK over our netns-bound netlink socket
                // (avoids musl if_nametoindex() depending on AF_UNIX inside restricted systemd sandbox).
                let mut req = vec![0u8; 32];
                req[0..4].copy_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
                req[4..6].copy_from_slice(&18u16.to_ne_bytes()); // RTM_GETLINK
                req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
                req[8..12].copy_from_slice(&1u32.to_ne_bytes());
                let _ = unsafe { libc::send(fd, req.as_ptr() as *const _, req.len(), 0) };
                let mut buf = vec![0u8; 32768];
                let mut done = false;
                while !done {
                    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                    if n <= 0 {
                        break;
                    }
                    let mut off = 0usize;
                    let tot = n as usize;
                    while off + 16 <= tot {
                        let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                        let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                        if mlen < 16 || off + mlen > tot {
                            break;
                        }
                        if mtype == NLMSG_DONE || mtype == NLMSG_ERROR {
                            done = true;
                            break;
                        }
                        if mtype == 16 && mlen >= 32 {
                            // RTM_NEWLINK: ifi_index at offset +16+4..+16+8
                            let ifi_index = i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap()) as u32;
                            for (t, v) in parse_nlas(&buf[off + 32..off + mlen]) {
                                if t == 3 && !v.is_empty() {
                                    // IFLA_IFNAME
                                    if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(v) {
                                        if let Ok(s) = cs.to_str() {
                                            if ifaces.iter().any(|want| want == s) {
                                                idxs.insert(s.to_string(), ifi_index);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        off += align4(mlen);
                    }
                }
                Ok((fd, idxs))
            });
            let (fd, if_indices) = handle.join().map_err(|_| "netlink helper panicked".to_string())??;
            Ok(Self {
                fd,
                seq: 0,
                proto,
                if_indices,
            })
        }

        pub fn ifindex(&self, name: &str) -> Result<u32, String> {
            self.if_indices
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown interface index for '{name}'"))
        }

        fn send_and_ack(&mut self, msg_type: u16, flags: u16, body: &[u8]) -> Result<(), String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&msg_type.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | flags).to_ne_bytes());
            pkt.extend_from_slice(&self.seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(body);

            let sent = unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) };
            if sent < 0 {
                return Err(format!("netlink send failed: {}", std::io::Error::last_os_error()));
            }
            let mut resp = [0u8; 4096];
            let n = unsafe { libc::recv(self.fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
            if n < 20 {
                return Err(format!("short netlink ack ({n} bytes)"));
            }
            let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
            if rtype == NLMSG_ERROR {
                let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
                if errno == 0 {
                    Ok(())
                } else {
                    Err(format!("netlink error errno={errno} ({})", std::io::Error::from_raw_os_error(-errno)))
                }
            } else {
                Ok(())
            }
        }

        /// Ensures high-priority IPv6 rule `pref <prio> to <prefix>/<len> lookup main` (Mythos M1).
        pub fn ensure_v6_main_rule(&mut self, pref: u32, prefix: Ipv6Addr, len: u8) -> Result<(), String> {
            // struct fib_rule_hdr: [0]=family,[1]=dst_len,[2]=src_len,[3]=tos,[4]=table,[5]=res1,[6]=res2,[7]=action,[8..12]=flags
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8; // family
            body[1] = len; // dst_len
            body[4] = RT_TABLE_MAIN; // table
            body[7] = 1; // FR_ACT_TO_TBL
            push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[self.proto]);
            push_nla(&mut body, FRA_DST, &prefix.octets());
            match self.send_and_ack(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &body) {
                Ok(()) => Ok(()),
                Err(e) if e.contains("errno=-17") => Ok(()), // EEXIST is fine
                Err(e) => Err(e),
            }
        }

        /// Ensures an IPv4 `fwmark <mark> -> table <table_id>` rule tagged `FRA_PROTOCOL = proto`.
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
                Ok(()) => Ok(()),
                Err(e) if e.contains("errno=-17") => Ok(()),
                Err(e) => Err(e),
            }
        }

        /// Installs a `blackhole <prefix>/<len>` fallback guard for a SID block.
        pub fn ensure_v6_blackhole(&mut self, prefix: Ipv6Addr, len: u8) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = len;
            body[4] = RT_TABLE_MAIN;
            body[5] = self.proto;
            body[6] = RT_SCOPE_NOWHERE;
            body[7] = RTN_BLACKHOLE;
            push_nla(&mut body, RTA_DST, &prefix.octets());
            let metric: u32 = 4096;
            push_nla(&mut body, 6, &metric.to_ne_bytes()); // RTA_PRIORITY
            self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body)
        }

        #[allow(dead_code)]
        pub fn delete_v4_rule(&mut self, pref: u32) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[self.proto]);
            self.send_and_ack(RTM_DELRULE, 0, &body)
        }

        /// Make-before-break route installation (`NLM_F_CREATE | NLM_F_REPLACE`).
        pub fn install_route(&mut self, route: &DesiredRoute) -> Result<(), String> {
            let oif = self.ifindex(&route.oif_name)?;
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8; // rtm_family
            body[1] = route.prefix_len; // rtm_dst_len
            body[4] = RT_TABLE_UNSPEC; // rtm_table (>255 uses RTA_TABLE!)
            body[5] = route.proto; // rtm_protocol
            body[6] = RT_SCOPE_UNIVERSE; // rtm_scope
            body[7] = RTN_UNICAST; // rtm_type

            push_nla(&mut body, RTA_TABLE, &route.table_id.to_ne_bytes());
            push_nla(&mut body, RTA_DST, &route.dst.octets());
            push_nla(&mut body, RTA_OIF, &oif.to_ne_bytes());
            push_nested_nla(&mut body, RTA_METRICS, |m| {
                push_nla(m, RTAX_MTU, &route.route_mtu.to_ne_bytes());
            });

            match &route.encap {
                EncapSpec::Seg6 { reduced, segs } => {
                    push_nla(&mut body, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_SEG6.to_ne_bytes());
                    let srh = encode_seg6_iptunnel_srh(*reduced, segs);
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, SEG6_IPTUNNEL_SRH, &srh);
                    });
                }
                EncapSpec::Mpls { labels, gateway, .. } => {
                    push_nla(&mut body, RTA_GATEWAY, &gateway.octets());
                    push_nla(&mut body, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_MPLS.to_ne_bytes());
                    let stack = encode_mpls_label_stack(labels);
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, MPLS_IPTUNNEL_DST, &stack);
                    });
                }
            }

            self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body)
        }

        #[allow(dead_code)]
        pub fn delete_route(&mut self, key: &RouteKey) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            body[1] = key.prefix_len;
            body[4] = RT_TABLE_UNSPEC;
            body[5] = self.proto;
            push_nla(&mut body, RTA_TABLE, &key.table_id.to_ne_bytes());
            push_nla(&mut body, RTA_DST, &key.dst.octets());
            self.send_and_ack(RTM_DELROUTE, 0, &body)
        }

        /// Dumps all IPv4 routes owned by `self.proto` across ALL routing tables.
        pub fn dump_managed_v4_routes(&mut self) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET as u8;
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt.extend_from_slice(&self.seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(&body);

            let sent = unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) };
            if sent < 0 {
                return Err(format!("netlink dump send failed: {}", std::io::Error::last_os_error()));
            }

            let mut out = BTreeMap::new();
            let mut buf = vec![0u8; 65536];
            let mut done = false;
            while !done {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n < 0 {
                    return Err(format!("netlink dump recv failed: {}", std::io::Error::last_os_error()));
                }
                let mut off = 0usize;
                let tot = n as usize;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    if mlen < 16 || off + mlen > tot {
                        break;
                    }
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
                        if proto == self.proto {
                            let prefix_len = rtm[1];
                            let mut table_id = rtm[4] as u32;
                            let mut dst = Ipv4Addr::UNSPECIFIED;
                            let mut oif_index = 0u32;
                            let mut mtu = None;
                            let mut encap_type = None;
                            let mut seg6_mode = None;
                            let mut seg6_segs = Vec::new();
                            let mut mpls_labels = Vec::new();

                            for (t, v) in parse_nlas(&buf[off + 28..off + mlen]) {
                                match t {
                                    RTA_TABLE if v.len() == 4 => {
                                        table_id = u32::from_ne_bytes(v.try_into().unwrap());
                                    }
                                    RTA_DST if v.len() == 4 => {
                                        dst = Ipv4Addr::new(v[0], v[1], v[2], v[3]);
                                    }
                                    RTA_OIF if v.len() == 4 => {
                                        oif_index = u32::from_ne_bytes(v.try_into().unwrap());
                                    }
                                    RTA_METRICS => {
                                        for (mt, mv) in parse_nlas(v) {
                                            if mt == RTAX_MTU && mv.len() == 4 {
                                                mtu = Some(u32::from_ne_bytes(mv.try_into().unwrap()));
                                            }
                                        }
                                    }
                                    RTA_ENCAP_TYPE if v.len() == 2 => {
                                        encap_type = Some(u16::from_ne_bytes([v[0], v[1]]));
                                    }
                                    RTA_ENCAP => {
                                        for (et, ev) in parse_nlas(v) {
                                            if et == SEG6_IPTUNNEL_SRH && ev.len() >= 12 {
                                                seg6_mode = Some(u32::from_ne_bytes(ev[0..4].try_into().unwrap()));
                                                let srh = &ev[4..];
                                                let hdrlen = srh[1] as usize;
                                                let count = hdrlen / 2;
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
                                                for chunk in ev.chunks_exact(4) {
                                                    let lse = u32::from_be_bytes(chunk.try_into().unwrap());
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
                                    oif_index,
                                    mtu,
                                    encap_type,
                                    seg6_mode,
                                    seg6_segs,
                                    mpls_labels,
                                },
                            );
                        }
                    }
                    off += align4(mlen);
                }
            }
            Ok(out)
        }

        /// Full field-by-field read-back verification after every installation (Stage 2 Acceptance #7).
        pub fn verify_route(&mut self, desired: &DesiredRoute) -> Result<(), String> {
            let expected_oif = self.ifindex(&desired.oif_name)?;
            let routes = self.dump_managed_v4_routes()?;
            let key = RouteKey {
                table_id: desired.table_id,
                dst: desired.dst,
                prefix_len: desired.prefix_len,
            };
            let obs = routes
                .get(&key)
                .ok_or_else(|| format!("read-back missing route {key:?}"))?;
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
                EncapSpec::Mpls { labels, .. } => {
                    if obs.encap_type != Some(LWTUNNEL_ENCAP_MPLS) {
                        return Err(format!("encap_type mismatch: got {:?}", obs.encap_type));
                    }
                    if &obs.mpls_labels != labels {
                        return Err(format!("mpls labels mismatch: expected {labels:?}, got {:?}", obs.mpls_labels));
                    }
                }
            }
            Ok(())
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
        pub fn open(_netns: &str, proto: u8, _ifaces: &[String]) -> Result<Self, String> {
            Ok(Self { proto })
        }
        pub fn ensure_v6_main_rule(&mut self, _pref: u32, _prefix: Ipv6Addr, _len: u8) -> Result<(), String> {
            Ok(())
        }
        pub fn ensure_v4_fwmark_rule(&mut self, _pref: u32, _fwmark: u32, _table_id: u32) -> Result<(), String> {
            Ok(())
        }
        pub fn ensure_v6_blackhole(&mut self, _prefix: Ipv6Addr, _len: u8) -> Result<(), String> {
            Ok(())
        }
        pub fn install_route(&mut self, _route: &DesiredRoute) -> Result<(), String> {
            Ok(())
        }
        pub fn delete_route(&mut self, _key: &RouteKey) -> Result<(), String> {
            Ok(())
        }
        pub fn dump_managed_v4_routes(&mut self) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            let _ = self.proto;
            Ok(BTreeMap::new())
        }
        pub fn verify_route(&mut self, _desired: &DesiredRoute) -> Result<(), String> {
            Ok(())
        }
    }
}

pub use imp::NetnsRouteProgrammer;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seg6_srh_encodes_reversed_segments() {
        let s1: Ipv6Addr = "fd7e:7e0f:2::1".parse().unwrap();
        let s2: Ipv6Addr = "fd7e:7e0f:4::d010".parse().unwrap();
        let raw = encode_seg6_iptunnel_srh(false, &[s1, s2]);
        assert_eq!(u32::from_ne_bytes(raw[0..4].try_into().unwrap()), 1); // ENCAP
        assert_eq!(raw[5], 4); // hdrlen = 2*2
        assert_eq!(raw[6], 4); // type = 4
        assert_eq!(raw[7], 1); // segments_left
        assert_eq!(raw[8], 1); // first_segment
        // First slot must be s2 (reversed!)
        assert_eq!(&raw[12..28], &s2.octets());
        assert_eq!(&raw[28..44], &s1.octets());
    }

    #[test]
    fn mpls_stack_sets_bos_on_bottom_label_only() {
        let raw = encode_mpls_label_stack(&[2024, 1104]);
        assert_eq!(raw.len(), 8);
        let l0 = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let l1 = u32::from_be_bytes(raw[4..8].try_into().unwrap());
        assert_eq!(l0 >> 12, 2024);
        assert_eq!((l0 >> 8) & 1, 0);
        assert_eq!(l1 >> 12, 1104);
        assert_eq!((l1 >> 8) & 1, 1);
    }
}
