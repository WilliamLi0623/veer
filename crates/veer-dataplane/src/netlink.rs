use crate::{
    DesiredRoute, DesiredV6Route, EncapSpec, EncapSpecV6, NexthopV6Spec, ObservedV6Route,
    ResilientNhGroupSpec, RouteActionV6, RouteKeyV6, Seg6LocalSpec,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Protocol and route-scope allowlist enforced by `NetnsRouteProgrammer` when writing.
///
/// Empty `allowed_protos` permits isolated-netns probes (`apply_unrestricted()`); a non-empty
/// allowlist restricts every mutating rtnetlink route/rule/nexthop message to explicitly owned
/// `RTPROT_*` IDs (and optional `RTPROT_STATIC` IPv6 `/48` locators), forming the groundwork
/// for future opt-in `v0.4+` underlay split and host modes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteScope {
    pub allowed_protos: Vec<u8>,
    pub allow_static_v6_locators: bool,
}

impl WriteScope {
    pub fn unrestricted() -> Self {
        Self {
            allowed_protos: Vec::new(),
            allow_static_v6_locators: true,
        }
    }

    pub fn for_protos(mut allowed_protos: Vec<u8>, allow_static_v6_locators: bool) -> Self {
        allowed_protos.sort_unstable();
        allowed_protos.dedup();
        Self {
            allowed_protos,
            allow_static_v6_locators,
        }
    }
}

/// Defense-in-depth dataplane write firewall mode enforced inside `NetnsRouteProgrammer`
/// and `WgNetlinkClient`. Defaults fail-closed to `Blocked`. In `Blocked` mode (or on any
/// out-of-scope mutation under `Apply(WriteScope)`), mutating netlink requests return `Err`
/// (never faking `Ok(())`, so 2PC can never commit a blocked write) and increment the shared
/// `te_write_blocked_total` counter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WriteMode {
    #[default]
    Blocked,
    Apply(WriteScope),
}

impl WriteMode {
    pub fn apply_unrestricted() -> Self {
        Self::Apply(WriteScope::unrestricted())
    }

    pub fn apply_scoped(allowed_protos: Vec<u8>, allow_static_v6_locators: bool) -> Self {
        Self::Apply(WriteScope::for_protos(
            allowed_protos,
            allow_static_v6_locators,
        ))
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked)
    }
}

/// Returns true for mutating rtnetlink message types (`RTM_{NEW,DEL}{LINK,ADDR,ROUTE,NEIGH,RULE,NEXTHOP}`).
pub fn is_mutating_rtnetlink_msg(msg_type: u16) -> bool {
    matches!(
        msg_type,
        16 | 17 | 20 | 21 | 24 | 25 | 28 | 29 | 32 | 33 | 104 | 105
    )
}

/// Validates whether a netlink message `(msg_type, body)` is permitted under `mode`.
pub fn check_rtnetlink_write_allowed(
    mode: &WriteMode,
    msg_type: u16,
    body: &[u8],
) -> Result<(), String> {
    if !is_mutating_rtnetlink_msg(msg_type) {
        return Ok(());
    }
    let WriteMode::Apply(scope) = mode else {
        return Err(format!("WriteBlocked(msg={msg_type})"));
    };
    if scope.allowed_protos.is_empty() {
        return Ok(());
    }
    match msg_type {
        // RTM_NEWROUTE (24) / RTM_DELROUTE (25): rtm_family=body[0], rtm_dst_len=body[1],
        // rtm_table=body[4], rtm_protocol=body[5].
        24 | 25 => {
            let proto = body.get(5).copied().unwrap_or(0);
            if scope.allowed_protos.contains(&proto) {
                return Ok(());
            }
            if msg_type == 24
                && scope.allow_static_v6_locators
                && proto == 4
                && body.first().copied() == Some(AF_INET6_NL)
                && body.get(1).copied() == Some(48)
                && body.get(4).copied() == Some(254)
            {
                return Ok(());
            }
            Err(format!(
                "WriteScopeBlocked(msg={msg_type}, proto={proto}, allowed={:?})",
                scope.allowed_protos
            ))
        }
        // RTM_NEWRULE (32) / RTM_DELRULE (33): FRA_PROTOCOL (21) in rule NLAs (&body[12..]).
        32 | 33 => {
            let mut proto = None;
            if body.len() >= 12 {
                for (t, v) in parse_nlas(&body[12..]) {
                    if t == 21 && !v.is_empty() {
                        proto = Some(v[0]);
                        break;
                    }
                }
            }
            if proto.is_some_and(|p| scope.allowed_protos.contains(&p)) {
                Ok(())
            } else {
                Err(format!(
                    "WriteScopeBlocked(msg={msg_type}, rule_proto={proto:?}, allowed={:?})",
                    scope.allowed_protos
                ))
            }
        }
        // RTM_NEWNEXTHOP (104): nh_protocol=body[2].
        104 => {
            let proto = body.get(2).copied().unwrap_or(0);
            if scope.allowed_protos.contains(&proto) {
                Ok(())
            } else {
                Err(format!(
                    "WriteScopeBlocked(msg={msg_type}, nh_proto={proto}, allowed={:?})",
                    scope.allowed_protos
                ))
            }
        }
        // RTM_DELNEXTHOP (105): Linux requires zeroed nhmsg header; protocol ownership is enforced
        // by validate_rollback_protos + dump_nexthops_for_proto prior to sending.
        105 => Ok(()),
        // Scoped runtime never mutates links, addresses, or neighbor tables via NetnsRouteProgrammer.
        _ => Err(format!("WriteScopeBlocked(non_route_msg={msg_type})")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteKey {
    pub table_id: u32,
    pub dst: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedIfaceAddr {
    pub family: u8,
    pub addr: String,
    pub is_link_local: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedLinkInfo {
    pub name: String,
    pub ifindex: u32,
    pub mtu: u32,
    pub is_virtual: bool,
    pub kind: Option<String>,
    pub mac: Option<[u8; 6]>,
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

/// Parsed Linux FIB policy rule (`RTM_NEWRULE` / `RTM_GETRULE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRule {
    pub family: u8,
    pub dst_len: u8,
    pub proto: u8,
    pub priority: Option<u32>,
    pub fwmark: Option<u32>,
    pub table_id: u32,
    pub dst_v4: Option<Ipv4Addr>,
    pub dst_v6: Option<Ipv6Addr>,
}

/// Summary of live functional kernel feature probes executed inside an anonymous netns.
#[derive(Debug, Clone)]
pub struct KernelFeatureProbe {
    pub dummy_sr0: Result<(), String>,
    pub seg6local_next_csid: Result<(), String>,
    pub vrf_end_dt4: Result<(), String>,
    pub seg6_encap_red: Result<(), String>,
    pub nexthop_v6: Result<(), String>,
    pub resilient_nh_group: Result<(), String>,
    pub mpls_iptunnel: Option<Result<(), String>>,
}

const NLA_F_NESTED: u16 = 0x8000;
#[cfg(target_os = "linux")]
const RTM_NEWLINK: u16 = 16;
#[cfg(target_os = "linux")]
const RTM_NEWADDR: u16 = 20;
#[cfg(target_os = "linux")]
const RTM_GETADDR: u16 = 22;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_NEWROUTE: u16 = 24;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_DELROUTE: u16 = 25;
#[cfg(target_os = "linux")]
const RTM_GETROUTE: u16 = 26;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_NEWRULE: u16 = 32;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_DELRULE: u16 = 33;
#[cfg(target_os = "linux")]
const RTM_GETRULE: u16 = 34;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_NEWNEXTHOP: u16 = 104;
#[cfg(any(target_os = "linux", feature = "fault-inject"))]
const RTM_DELNEXTHOP: u16 = 105;
#[cfg(target_os = "linux")]
const RTM_GETNEXTHOP: u16 = 106;

#[cfg(target_os = "linux")]
const IFLA_ADDRESS: u16 = 1;
#[cfg(target_os = "linux")]
const IFLA_IFNAME: u16 = 3;
#[cfg(target_os = "linux")]
const IFLA_MTU: u16 = 4;
#[cfg(target_os = "linux")]
const IFLA_LINKINFO: u16 = 18;
#[cfg(target_os = "linux")]
const IFLA_INFO_KIND: u16 = 1;
#[cfg(target_os = "linux")]
const IFLA_INFO_DATA: u16 = 2;
#[cfg(target_os = "linux")]
const IFLA_VRF_TABLE: u16 = 1;
#[cfg(target_os = "linux")]
const IFA_ADDRESS: u16 = 1;
#[cfg(target_os = "linux")]
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const RTA_OIF: u16 = 4;
#[cfg(any(target_os = "linux", test))]
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const RTA_METRICS: u16 = 8;
const RTA_TABLE: u16 = 15;
#[cfg(any(target_os = "linux", test))]
const RTA_ENCAP_TYPE: u16 = 21;
#[cfg(any(target_os = "linux", test))]
const RTA_ENCAP: u16 = 22;
#[cfg(target_os = "linux")]
const RTA_NH_ID: u16 = 30;

#[cfg(target_os = "linux")]
const NHA_ID: u16 = 1;
#[cfg(target_os = "linux")]
const NHA_GROUP: u16 = 2;
#[cfg(target_os = "linux")]
const NHA_GROUP_TYPE: u16 = 3;
#[cfg(target_os = "linux")]
const NHA_OIF: u16 = 5;
#[cfg(target_os = "linux")]
const NHA_GATEWAY: u16 = 6;
#[cfg(target_os = "linux")]
const NHA_ENCAP_TYPE: u16 = 7;
#[cfg(target_os = "linux")]
const NHA_ENCAP: u16 = 8;
#[cfg(target_os = "linux")]
const NHA_RES_GROUP: u16 = 12;
#[cfg(target_os = "linux")]
const NHA_RES_GROUP_BUCKETS: u16 = 1;
#[cfg(target_os = "linux")]
const NEXTHOP_GRP_TYPE_RES: u16 = 1;

#[cfg(any(target_os = "linux", test))]
const RTAX_MTU: u16 = 2;
const LWTUNNEL_ENCAP_MPLS: u16 = 1;
const LWTUNNEL_ENCAP_SEG6: u16 = 5;
const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;
#[cfg(any(target_os = "linux", test))]
const MPLS_IPTUNNEL_DST: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const SEG6_IPTUNNEL_SRH: u16 = 1;
// Per <linux/seg6_iptunnel.h>: 0=INLINE, 1=ENCAP, 2=L2ENCAP, 3=ENCAP_RED, 4=L2ENCAP_RED.
const SEG6_IPTUN_MODE_ENCAP: u32 = 1;
#[allow(dead_code)]
const SEG6_IPTUN_MODE_L2ENCAP: u32 = 2;
const SEG6_IPTUN_MODE_ENCAP_RED: u32 = 3;
#[allow(dead_code)]
const SEG6_IPTUN_MODE_L2ENCAP_RED: u32 = 4;

// Per <linux/seg6_local.h> (verified against Linux v6.12 uAPI).
const SEG6_LOCAL_ACTION: u16 = 1;
const SEG6_LOCAL_SRH: u16 = 2;
const SEG6_LOCAL_TABLE: u16 = 3;
const SEG6_LOCAL_NH6: u16 = 5;
const SEG6_LOCAL_OIF: u16 = 7;
const SEG6_LOCAL_VRFTABLE: u16 = 9;
#[allow(dead_code)]
const SEG6_LOCAL_COUNTERS: u16 = 10;
const SEG6_LOCAL_FLAVORS: u16 = 11;

const SEG6_LOCAL_ACTION_END: u32 = 1;
const SEG6_LOCAL_ACTION_END_X: u32 = 2;
const SEG6_LOCAL_ACTION_END_DX2: u32 = 4;
const SEG6_LOCAL_ACTION_END_DT6: u32 = 7;
const SEG6_LOCAL_ACTION_END_DT4: u32 = 8;
const SEG6_LOCAL_ACTION_END_B6_ENCAP: u32 = 10;
const SEG6_LOCAL_ACTION_END_DT46: u32 = 16;

const SEG6_LOCAL_FLV_OPERATION: u16 = 1;
const SEG6_LOCAL_FLV_LCBLOCK_BITS: u16 = 2;
const SEG6_LOCAL_FLV_LCNODE_FCT_BITS: u16 = 3;
const SEG6_LOCAL_FLV_OP_NEXT_CSID: u32 = 4;
const SEG6_LOCAL_FLV_NEXT_CSID_MASK: u32 = 1 << SEG6_LOCAL_FLV_OP_NEXT_CSID;
const NEXT_CSID_LCBLOCK_BITS: u8 = 32;
const NEXT_CSID_LCNODE_FCT_BITS: u8 = 16;

const FRA_DST: u16 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;
pub const AF_INET_NL: u8 = 2;
pub const AF_INET6_NL: u8 = 10;
const AF_INET_RULE: u8 = AF_INET_NL;
const AF_INET6_RULE: u8 = AF_INET6_NL;

const RTN_UNICAST: u8 = 1;
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RT_SCOPE_UNIVERSE: u8 = 0;
#[cfg(target_os = "linux")]
const RT_SCOPE_NOWHERE: u8 = 255;
const RT_TABLE_UNSPEC: u8 = 0;
#[cfg(any(target_os = "linux", test))]
const RT_TABLE_MAIN: u8 = 254;
#[cfg(any(target_os = "linux", test))]
const AF_MPLS: u8 = 28;
#[cfg(target_os = "linux")]
const NLM_F_DUMP_INTR: u16 = 0x10;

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

/// Encodes raw RFC 8754 `struct ipv6_sr_hdr` (without `seg6_iptunnel_encap.mode` prefix),
/// shared by `SEG6_IPTUNNEL_SRH` and `SEG6_LOCAL_SRH` (`End.B6.Encaps`).
fn encode_raw_srh(segs_forward: &[Ipv6Addr]) -> Result<Vec<u8>, String> {
    let n = segs_forward.len();
    if n == 0 || n > 127 {
        return Err(format!("invalid segment count {n} (must be 1..=127)"));
    }
    let mut out = Vec::with_capacity(8 + 16 * n);
    out.push(0); // nexthdr
    out.push((2 * n) as u8); // hdrlen in 8-byte units excluding first 8 B
    out.push(4); // IPV6_SRCRT_TYPE_4
    out.push((n - 1) as u8); // segments_left
    out.push((n - 1) as u8); // first_segment
    out.push(0); // flags
    out.extend_from_slice(&0u16.to_be_bytes()); // tag
    for sid in segs_forward.iter().rev() {
        out.extend_from_slice(&sid.octets());
    }
    Ok(out)
}

/// Parses raw RFC 8754 `struct ipv6_sr_hdr` back into forward-ordered `Vec<Ipv6Addr>`.
/// Uses `first_segment + 1` (`srh[4] + 1`, RFC 8754 `Last Entry`) bounded by `hdrlen / 2`
/// so trailing SRH TLVs are never misparsed as extra segments.
fn parse_raw_srh(srh: &[u8]) -> Option<Vec<Ipv6Addr>> {
    if srh.len() < 8 || srh[2] != 4 {
        return None;
    }
    let hdrlen = srh[1] as usize;
    if hdrlen < 2 {
        return None;
    }
    let max_segs_in_hdr = hdrlen / 2;
    let count = (srh[4] as usize) + 1;
    if count == 0 || count > max_segs_in_hdr {
        return None;
    }
    let needed = 8usize.checked_add(count.checked_mul(16)?)?;
    if srh.len() < needed {
        return None;
    }
    let mut segs = Vec::with_capacity(count);
    for i in 0..count {
        let so = 8 + i * 16;
        let b: [u8; 16] = srh[so..so + 16].try_into().ok()?;
        segs.push(Ipv6Addr::from(b));
    }
    segs.reverse();
    Some(segs)
}

/// Encodes `struct ipv6_sr_hdr` + mode inside `SEG6_IPTUNNEL_SRH` (reversed per RFC 8754).
pub fn encode_seg6_iptunnel_srh(
    reduced: bool,
    segs_forward: &[Ipv6Addr],
) -> Result<Vec<u8>, String> {
    let raw = encode_raw_srh(segs_forward)?;
    let mode = if reduced {
        SEG6_IPTUN_MODE_ENCAP_RED
    } else {
        SEG6_IPTUN_MODE_ENCAP
    };
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&mode.to_ne_bytes());
    out.extend_from_slice(&raw);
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

/// Prefixes that the kernel delivers to this node itself, in any routing table of the namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalPrefixes {
    pub v4: Vec<(Ipv4Addr, u8)>,
    pub v6: Vec<(Ipv6Addr, u8)>,
}

#[cfg(any(target_os = "linux", test))]
impl LocalPrefixes {
    /// Takes in an `RTM_NEWROUTE` message (from `struct rtmsg` on) if it is of type `rt_type`.
    fn push_route(&mut self, msg: &[u8], rt_type: u8) {
        if msg.len() < 12 || msg[7] != rt_type {
            return;
        }
        let dst_len = msg[1];
        let dst = find_nla(&msg[12..], RTA_DST);
        // A default route has no destination attribute.
        if msg[0] == AF_INET_NL {
            let raw = dst.unwrap_or(&[0; 4]);
            if let Ok(b) = <[u8; 4]>::try_from(raw) {
                self.v4.push((Ipv4Addr::from(b), dst_len));
            }
        } else if msg[0] == AF_INET6_NL {
            let raw = dst.unwrap_or(&[0; 16]);
            if let Ok(b) = <[u8; 16]>::try_from(raw) {
                self.v6.push((Ipv6Addr::from(b), dst_len));
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn push_local_route(&mut self, msg: &[u8], family: u8) {
        if msg.len() < 12 || msg[0] != family {
            return;
        }
        let rt_type = msg[7];
        let wanted = if family == AF_INET_NL {
            rt_type == 2 || rt_type == 3 // local or broadcast
        } else {
            rt_type == 2 || rt_type == 4 // local or anycast
        };
        if wanted {
            self.push_route(msg, rt_type);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn find_nla(data: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        if len < 4 || off + len > data.len() {
            break;
        }
        let kind = u16::from_ne_bytes([data[off + 2], data[off + 3]]) & 0x3fff;
        if kind == wanted {
            return Some(&data[off + 4..off + len]);
        }
        off += align4(len);
    }
    None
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

/// Parses one IPv4 `RTM_NEWROUTE` dump payload (`rtmsg` followed by its attributes). The seg6 and
/// MPLS encap sub-attributes share type 1 and the kernel emits `RTA_ENCAP` before
/// `RTA_ENCAP_TYPE`, so the encap is decoded only after every attribute has been read.
#[cfg(any(target_os = "linux", test))]
fn parse_v4_route_msg(msg: &[u8]) -> Option<ObservedRoute> {
    if msg.len() < 12 {
        return None;
    }
    let prefix_len = msg[1];
    let proto = msg[5];
    let scope = msg[6];
    let rtm_type = msg[7];
    let mut table_id = msg[4] as u32;
    let mut dst = Ipv4Addr::UNSPECIFIED;
    let mut gateway = None;
    let mut oif_index = 0u32;
    let mut mtu = None;
    let mut encap_type = None;
    let mut encap_raw = None;
    let mut seg6_mode = None;
    let mut seg6_segs = Vec::new();
    let mut mpls_labels = Vec::new();

    for (t, v) in parse_nlas(&msg[12..]) {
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
            RTA_ENCAP => encap_raw = Some(v),
            _ => {}
        }
    }
    if let Some(v) = encap_raw {
        for (et, ev) in parse_nlas(v) {
            match encap_type {
                Some(LWTUNNEL_ENCAP_SEG6) if et == SEG6_IPTUNNEL_SRH && ev.len() >= 12 => {
                    seg6_mode = Some(u32::from_ne_bytes(ev[0..4].try_into().unwrap()));
                    if let Some(parsed) = parse_raw_srh(&ev[4..]) {
                        seg6_segs = parsed;
                    }
                }
                Some(LWTUNNEL_ENCAP_MPLS) if et == MPLS_IPTUNNEL_DST => {
                    let lses = ev.as_chunks::<4>().0.iter();
                    mpls_labels.extend(lses.map(|c| u32::from_be_bytes(*c) >> 12));
                }
                _ => {}
            }
        }
    }
    Some(ObservedRoute {
        key: RouteKey {
            table_id,
            dst,
            prefix_len,
        },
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
    })
}

/// Parses a Linux `fib_rule_hdr` (12 bytes) + trailing netlink attributes into `ObservedRule`.
pub fn parse_rule_msg(hdr: &[u8], attrs: &[u8]) -> Option<ObservedRule> {
    if hdr.len() < 12 {
        return None;
    }
    let family = hdr[0];
    let dst_len = hdr[1];
    let mut table_id = hdr[4] as u32;
    let mut proto = 0u8;
    let mut priority = None;
    let mut fwmark = None;
    let mut dst_v4 = None;
    let mut dst_v6 = None;
    for (t, v) in parse_nlas(attrs) {
        match t {
            FRA_PRIORITY if v.len() == 4 => {
                priority = Some(u32::from_ne_bytes(v.try_into().unwrap()));
            }
            FRA_FWMARK if v.len() == 4 => {
                fwmark = Some(u32::from_ne_bytes(v.try_into().unwrap()));
            }
            FRA_TABLE if v.len() == 4 => {
                table_id = u32::from_ne_bytes(v.try_into().unwrap());
            }
            FRA_PROTOCOL if !v.is_empty() => {
                proto = v[0];
            }
            FRA_DST if family == AF_INET_RULE && v.len() == 4 => {
                dst_v4 = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            }
            FRA_DST if family == AF_INET6_RULE && v.len() == 16 => {
                let b: [u8; 16] = v.try_into().unwrap();
                dst_v6 = Some(Ipv6Addr::from(b));
            }
            _ => {}
        }
    }
    Some(ObservedRule {
        family,
        dst_len,
        proto,
        priority,
        fwmark,
        table_id,
        dst_v4,
        dst_v6,
    })
}

/// Ensures rollback operations never target reserved kernel/static protocol IDs (e.g. `RTPROT_STATIC = 4`).
pub fn validate_rollback_protos(protos: &[u8]) -> Result<(), String> {
    for &p in protos {
        if p <= 15 {
            return Err(format!(
                "refusing rollback for reserved rt_proto {p} (must be > 15)"
            ));
        }
    }
    Ok(())
}

/// Encodes an `RTM_DELROUTE` payload for an IPv6 route, preserving exact `rtm_protocol` and
/// optional `RTA_PRIORITY` (metric) so deleting e.g. `proto 199 metric 512` never touches a
/// sibling `proto 4 metric 1024` fallback route.
pub fn encode_v6_delroute_body(
    key: &RouteKeyV6,
    proto: u8,
    scope: u8,
    metric: Option<u32>,
) -> Vec<u8> {
    let mut dbody = vec![0u8; 12];
    dbody[0] = AF_INET6_NL;
    dbody[1] = key.prefix_len;
    dbody[4] = RT_TABLE_UNSPEC;
    dbody[5] = proto;
    dbody[6] = scope;
    push_nla(&mut dbody, RTA_TABLE, &key.table_id.to_ne_bytes());
    push_nla(&mut dbody, RTA_DST, &key.dst.octets());
    if let Some(m) = metric.filter(|&m| m > 0) {
        push_nla(&mut dbody, RTA_PRIORITY, &m.to_ne_bytes());
    }
    dbody
}

/// Encodes an `RTM_DELROUTE` payload for an AF_MPLS label route from its dumped `RTA_DST`.
/// `net/mpls` accepts only the main table, universe scope and `RTN_UNICAST`, and rejects
/// `RTA_TABLE`.
#[cfg(any(target_os = "linux", test))]
fn encode_mpls_delroute_body(dst_len: u8, proto: u8, label: &[u8]) -> Vec<u8> {
    let mut dbody = vec![0u8; 12];
    dbody[0] = AF_MPLS;
    dbody[1] = dst_len;
    dbody[4] = RT_TABLE_MAIN;
    dbody[5] = proto;
    dbody[6] = RT_SCOPE_UNIVERSE;
    dbody[7] = RTN_UNICAST;
    push_nla(&mut dbody, RTA_DST, label);
    dbody
}

/// Encodes nested `SEG6_LOCAL_*` attributes for Linux `LWTUNNEL_ENCAP_SEG6_LOCAL`.
pub fn encode_seg6_local_nlas(spec: &Seg6LocalSpec) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    match *spec {
        Seg6LocalSpec::EndNextCsid => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END.to_ne_bytes(),
            );
            push_nested_nla(&mut buf, SEG6_LOCAL_FLAVORS, |f| {
                push_nla(
                    f,
                    SEG6_LOCAL_FLV_OPERATION,
                    &SEG6_LOCAL_FLV_NEXT_CSID_MASK.to_ne_bytes(),
                );
                push_nla(f, SEG6_LOCAL_FLV_LCBLOCK_BITS, &[NEXT_CSID_LCBLOCK_BITS]);
                push_nla(
                    f,
                    SEG6_LOCAL_FLV_LCNODE_FCT_BITS,
                    &[NEXT_CSID_LCNODE_FCT_BITS],
                );
            });
        }
        Seg6LocalSpec::EndXNextCsid { nh6 } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_X.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_NH6, &nh6.octets());
            push_nested_nla(&mut buf, SEG6_LOCAL_FLAVORS, |f| {
                push_nla(
                    f,
                    SEG6_LOCAL_FLV_OPERATION,
                    &SEG6_LOCAL_FLV_NEXT_CSID_MASK.to_ne_bytes(),
                );
                push_nla(f, SEG6_LOCAL_FLV_LCBLOCK_BITS, &[NEXT_CSID_LCBLOCK_BITS]);
                push_nla(
                    f,
                    SEG6_LOCAL_FLV_LCNODE_FCT_BITS,
                    &[NEXT_CSID_LCNODE_FCT_BITS],
                );
            });
        }
        Seg6LocalSpec::EndDx2 { oif } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_DX2.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_OIF, &oif.to_ne_bytes());
        }
        Seg6LocalSpec::EndB6Encaps { ref srh } => {
            let raw = encode_raw_srh(srh)?;
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_B6_ENCAP.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_SRH, &raw);
        }
        Seg6LocalSpec::EndDt6Table { table } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_DT6.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_TABLE, &table.to_ne_bytes());
        }
        Seg6LocalSpec::EndDt6VrfTable { vrftable } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_DT6.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_VRFTABLE, &vrftable.to_ne_bytes());
        }
        Seg6LocalSpec::EndDt4VrfTable { vrftable } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_DT4.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_VRFTABLE, &vrftable.to_ne_bytes());
        }
        Seg6LocalSpec::EndDt46VrfTable { vrftable } => {
            push_nla(
                &mut buf,
                SEG6_LOCAL_ACTION,
                &SEG6_LOCAL_ACTION_END_DT46.to_ne_bytes(),
            );
            push_nla(&mut buf, SEG6_LOCAL_VRFTABLE, &vrftable.to_ne_bytes());
        }
    }
    Ok(buf)
}

/// Parses nested `SEG6_LOCAL_*` attributes back into a `Seg6LocalSpec` for 2PC verification.
pub fn parse_seg6_local_nlas(data: &[u8]) -> Option<Seg6LocalSpec> {
    let mut action = None;
    let mut nh6 = None;
    let mut oif = None;
    let mut srh = None;
    let mut table = None;
    let mut vrftable = None;
    let mut has_next_csid = false;
    let mut lcblock = None;
    let mut lcnode = None;

    for (t, v) in parse_nlas(data) {
        match t {
            SEG6_LOCAL_ACTION if v.len() == 4 => {
                action = Some(u32::from_ne_bytes(v.try_into().ok()?));
            }
            SEG6_LOCAL_SRH if v.len() >= 8 => {
                srh = parse_raw_srh(v);
            }
            SEG6_LOCAL_NH6 if v.len() == 16 => {
                let b: [u8; 16] = v.try_into().ok()?;
                nh6 = Some(Ipv6Addr::from(b));
            }
            SEG6_LOCAL_OIF if v.len() == 4 => {
                oif = Some(u32::from_ne_bytes(v.try_into().ok()?));
            }
            SEG6_LOCAL_TABLE if v.len() == 4 => {
                table = Some(u32::from_ne_bytes(v.try_into().ok()?));
            }
            SEG6_LOCAL_VRFTABLE if v.len() == 4 => {
                vrftable = Some(u32::from_ne_bytes(v.try_into().ok()?));
            }
            SEG6_LOCAL_FLAVORS => {
                for (ft, fv) in parse_nlas(v) {
                    match ft {
                        SEG6_LOCAL_FLV_OPERATION if fv.len() == 4 => {
                            let op = u32::from_ne_bytes(fv.try_into().ok()?);
                            has_next_csid = (op & SEG6_LOCAL_FLV_NEXT_CSID_MASK) != 0;
                        }
                        SEG6_LOCAL_FLV_LCBLOCK_BITS if !fv.is_empty() => lcblock = Some(fv[0]),
                        SEG6_LOCAL_FLV_LCNODE_FCT_BITS if !fv.is_empty() => lcnode = Some(fv[0]),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    match action? {
        SEG6_LOCAL_ACTION_END
            if has_next_csid
                && lcblock == Some(NEXT_CSID_LCBLOCK_BITS)
                && lcnode == Some(NEXT_CSID_LCNODE_FCT_BITS) =>
        {
            Some(Seg6LocalSpec::EndNextCsid)
        }
        SEG6_LOCAL_ACTION_END_X
            if has_next_csid
                && lcblock == Some(NEXT_CSID_LCBLOCK_BITS)
                && lcnode == Some(NEXT_CSID_LCNODE_FCT_BITS) =>
        {
            Some(Seg6LocalSpec::EndXNextCsid { nh6: nh6? })
        }
        SEG6_LOCAL_ACTION_END_DX2 => Some(Seg6LocalSpec::EndDx2 { oif: oif? }),
        SEG6_LOCAL_ACTION_END_B6_ENCAP => Some(Seg6LocalSpec::EndB6Encaps { srh: srh? }),
        SEG6_LOCAL_ACTION_END_DT6 => {
            if let Some(vt) = vrftable {
                Some(Seg6LocalSpec::EndDt6VrfTable { vrftable: vt })
            } else {
                Some(Seg6LocalSpec::EndDt6Table { table: table? })
            }
        }
        SEG6_LOCAL_ACTION_END_DT4 => Some(Seg6LocalSpec::EndDt4VrfTable {
            vrftable: vrftable?,
        }),
        SEG6_LOCAL_ACTION_END_DT46 => Some(Seg6LocalSpec::EndDt46VrfTable {
            vrftable: vrftable?,
        }),
        _ => None,
    }
}

/// Cross-platform pure validator checking an observed IPv4 kernel route against a `DesiredRoute`
/// (verifies type, scope, oif, mtu, and full SRv6/MPLS encap attributes).
pub fn check_observed_v4_route(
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
        return Err(format!(
            "type/scope mismatch: type={} scope={}",
            obs.rtm_type, obs.scope
        ));
    }
    if obs.oif_index != expected_oif {
        return Err(format!(
            "oif mismatch: expected {expected_oif}, got {}",
            obs.oif_index
        ));
    }
    if obs.mtu != Some(desired.route_mtu) {
        return Err(format!(
            "mtu mismatch: expected {}, got {:?}",
            desired.route_mtu, obs.mtu
        ));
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
                return Err(format!(
                    "seg6 mode mismatch: expected {exp_mode}, got {:?}",
                    obs.seg6_mode
                ));
            }
            if &obs.seg6_segs != segs {
                return Err(format!(
                    "seg6 segs mismatch: expected {segs:?}, got {:?}",
                    obs.seg6_segs
                ));
            }
        }
        EncapSpec::Mpls {
            labels, gateway, ..
        } => {
            if obs.encap_type != Some(LWTUNNEL_ENCAP_MPLS) {
                return Err(format!("encap_type mismatch: got {:?}", obs.encap_type));
            }
            if obs.gateway != Some(*gateway) {
                return Err(format!(
                    "mpls gateway mismatch: expected {gateway}, got {:?}",
                    obs.gateway
                ));
            }
            if &obs.mpls_labels != labels {
                return Err(format!(
                    "mpls labels mismatch: expected {labels:?}, got {:?}",
                    obs.mpls_labels
                ));
            }
        }
    }
    Ok(())
}

/// Verifies an observed IPv6 route against a desired IPv6 route specification (2PC read-back).
pub fn check_observed_v6_route(
    desired: &DesiredV6Route,
    expected_oif: Option<u32>,
    routes: &BTreeMap<RouteKeyV6, ObservedV6Route>,
) -> Result<(), String> {
    let key = RouteKeyV6 {
        table_id: desired.table_id,
        dst: desired.dst,
        prefix_len: desired.prefix_len,
    };
    let obs = routes
        .get(&key)
        .ok_or_else(|| format!("read-back missing v6 route {key:?}"))?;
    let exp_type = match desired.action {
        RouteActionV6::Unicast => RTN_UNICAST,
        RouteActionV6::Unreachable => RTN_UNREACHABLE,
        RouteActionV6::Blackhole => RTN_BLACKHOLE,
    };
    if obs.rtm_type != exp_type {
        return Err(format!(
            "v6 rtm_type mismatch: expected {exp_type}, got {}",
            obs.rtm_type
        ));
    }
    if obs.proto != desired.proto {
        return Err(format!(
            "v6 proto mismatch: expected {}, got {}",
            desired.proto, obs.proto
        ));
    }
    if let Some(oif) = expected_oif {
        if obs.oif_index != oif {
            return Err(format!(
                "v6 oif mismatch: expected {oif}, got {}",
                obs.oif_index
            ));
        }
    }
    if let Some(gw) = desired.gateway {
        if obs.gateway != Some(gw) {
            return Err(format!(
                "v6 gateway mismatch: expected {gw}, got {:?}",
                obs.gateway
            ));
        }
    }
    if let Some(mtu) = desired.mtu {
        if obs.mtu != Some(mtu) {
            return Err(format!(
                "v6 mtu mismatch: expected {mtu}, got {:?}",
                obs.mtu
            ));
        }
    }
    if let Some(metric) = desired.metric {
        if obs.metric != Some(metric) {
            return Err(format!(
                "v6 metric mismatch: expected {metric}, got {:?}",
                obs.metric
            ));
        }
    }
    if let Some(nh_id) = desired.nexthop_id {
        if obs.nexthop_id != Some(nh_id) {
            return Err(format!(
                "v6 nexthop_id mismatch: expected {nh_id}, got {:?}",
                obs.nexthop_id
            ));
        }
    }
    match &desired.encap {
        // A plain route must not pass for a same-key route that still encapsulates. Routes through
        // a nexthop object are identified by its id.
        EncapSpecV6::None => {
            if desired.nexthop_id.is_none() && obs.encap_type.is_some() {
                return Err(format!(
                    "v6 encap_type mismatch: expected none, got {:?}",
                    obs.encap_type
                ));
            }
        }
        EncapSpecV6::Seg6 { reduced, segs } => {
            let exp_mode = if *reduced {
                SEG6_IPTUN_MODE_ENCAP_RED
            } else {
                SEG6_IPTUN_MODE_ENCAP
            };
            if obs.encap_type != Some(LWTUNNEL_ENCAP_SEG6) {
                return Err(format!("v6 encap_type mismatch: got {:?}", obs.encap_type));
            }
            if obs.seg6_mode != Some(exp_mode) {
                return Err(format!(
                    "v6 seg6 mode mismatch: expected {exp_mode}, got {:?}",
                    obs.seg6_mode
                ));
            }
            if &obs.seg6_segs != segs {
                return Err(format!(
                    "v6 seg6 segs mismatch: expected {segs:?}, got {:?}",
                    obs.seg6_segs
                ));
            }
        }
        EncapSpecV6::Seg6Local(spec) => {
            if obs.encap_type != Some(LWTUNNEL_ENCAP_SEG6_LOCAL) {
                return Err(format!(
                    "v6 encap_type mismatch: expected SEG6_LOCAL, got {:?}",
                    obs.encap_type
                ));
            }
            if obs.seg6_local.as_ref() != Some(spec) {
                return Err(format!(
                    "v6 seg6local mismatch: expected {spec:?}, got {:?}",
                    obs.seg6_local
                ));
            }
        }
    }
    Ok(())
}

/// Per-`(proto, table_id)` IPv6 route dump map used by `verify_v6_routes_batch` (`F2`).
pub type V6RouteDumpMap =
    BTreeMap<(u8, u32), Result<BTreeMap<RouteKeyV6, ObservedV6Route>, String>>;

/// Cross-platform pure batch verifier mirroring `NetnsRouteProgrammer::verify_v6_routes_batch` (`F2`).
/// Evaluates each desired IPv6 route against the `(proto, table_id)` dump map in order.
pub fn check_observed_v6_routes_batch(
    routes: &[DesiredV6Route],
    expected_oifs: &[Result<Option<u32>, String>],
    dumps: &V6RouteDumpMap,
) -> Vec<Result<(), String>> {
    routes
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let expected_oif = match expected_oifs.get(idx) {
                Some(Ok(o)) => *o,
                Some(Err(e)) => return Err(e.clone()),
                None if r.oif_name.is_some() => {
                    return Err(format!(
                        "missing expected_oif resolution entry for route index {idx} (oif={:?})",
                        r.oif_name
                    ));
                }
                None => None,
            };
            let dump = dumps
                .get(&(r.proto, r.table_id))
                .ok_or_else(|| {
                    format!(
                        "missing v6 dump for (proto={}, table={})",
                        r.proto, r.table_id
                    )
                })?
                .as_ref()
                .map_err(Clone::clone)?;
            check_observed_v6_route(r, expected_oif, dump)
        })
        .collect()
}

#[cfg(feature = "fault-inject")]
mod fault_inject {
    use super::{
        AF_INET6_NL, AF_INET_NL, RTM_DELNEXTHOP, RTM_DELROUTE, RTM_DELRULE, RTM_NEWNEXTHOP,
        RTM_NEWROUTE, RTM_NEWRULE,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NetlinkFaultSpec {
        pub msg_type: Option<u16>,
        pub family: Option<u8>,
        pub nth: u64,
        pub count: u64,
        pub errno: i32,
    }

    impl NetlinkFaultSpec {
        /// Parses `fail:<MSG>:nth=<N>[:count=<K>]:errno=<ERRNO>`.
        /// Example: `fail:RTM_NEWROUTE_V4:nth=1:count=2:errno=ENOBUFS`.
        pub fn parse(raw: &str) -> Option<Self> {
            let mut parts = raw.trim().split(':');
            if parts.next()? != "fail" {
                return None;
            }
            let target = parts.next()?;
            let (msg_type, family) = match target {
                "ANY" => (None, None),
                "RTM_NEWROUTE" => (Some(RTM_NEWROUTE), None),
                "RTM_NEWROUTE_V4" => (Some(RTM_NEWROUTE), Some(AF_INET_NL)),
                "RTM_NEWROUTE_V6" => (Some(RTM_NEWROUTE), Some(AF_INET6_NL)),
                "RTM_DELROUTE" => (Some(RTM_DELROUTE), None),
                "RTM_DELROUTE_V4" => (Some(RTM_DELROUTE), Some(AF_INET_NL)),
                "RTM_DELROUTE_V6" => (Some(RTM_DELROUTE), Some(AF_INET6_NL)),
                "RTM_NEWRULE" => (Some(RTM_NEWRULE), None),
                "RTM_DELRULE" => (Some(RTM_DELRULE), None),
                "RTM_NEWNEXTHOP" => (Some(RTM_NEWNEXTHOP), None),
                "RTM_DELNEXTHOP" => (Some(RTM_DELNEXTHOP), None),
                _ => return None,
            };
            let mut nth: Option<u64> = None;
            let mut count: u64 = 1;
            let mut errno: Option<i32> = None;
            for kv in parts {
                let (k, v) = kv.split_once('=')?;
                match k {
                    "nth" => nth = v.parse::<u64>().ok().filter(|&n| n >= 1),
                    "count" => count = v.parse::<u64>().ok().filter(|&c| c >= 1)?,
                    "errno" => {
                        errno = match v {
                            "ENOBUFS" => Some(-105),
                            "ENODEV" => Some(-19),
                            "EPERM" => Some(-1),
                            "EINVAL" => Some(-22),
                            "EAGAIN" => Some(-11),
                            "EEXIST" => Some(-17),
                            "ESRCH" => Some(-3),
                            num => num.parse::<i32>().ok().map(|e| if e > 0 { -e } else { e }),
                        };
                    }
                    _ => return None,
                }
            }
            Some(Self {
                msg_type,
                family,
                nth: nth?,
                count,
                errno: errno?,
            })
        }
    }

    pub struct NetlinkFaultInjector {
        spec: NetlinkFaultSpec,
        hits: AtomicU64,
    }

    impl NetlinkFaultInjector {
        pub fn new(spec: NetlinkFaultSpec) -> Self {
            Self {
                spec,
                hits: AtomicU64::new(0),
            }
        }

        pub fn check(&self, msg_type: u16, family: Option<u8>) -> Option<i32> {
            if let Some(t) = self.spec.msg_type {
                if t != msg_type {
                    return None;
                }
            }
            if let Some(f) = self.spec.family {
                if family != Some(f) {
                    return None;
                }
            }
            let n = self.hits.fetch_add(1, Ordering::Relaxed) + 1;
            let end = self.spec.nth.saturating_add(self.spec.count);
            if n >= self.spec.nth && n < end {
                Some(self.spec.errno)
            } else {
                None
            }
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn check_env(msg_type: u16, body: &[u8]) -> Option<i32> {
        static INJECTOR: OnceLock<Option<NetlinkFaultInjector>> = OnceLock::new();
        let inj = INJECTOR
            .get_or_init(|| {
                let raw = std::env::var("VEER_FI_NETLINK").ok()?;
                NetlinkFaultSpec::parse(&raw).map(NetlinkFaultInjector::new)
            })
            .as_ref()?;
        inj.check(msg_type, body.first().copied())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::unix::io::RawFd;

    const NETLINK_ROUTE: libc::c_int = 0;
    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_GET_STRICT_CHK: libc::c_int = 12;
    const RTMGRP_LINK: u32 = 1;
    const RTM_DELLINK: u16 = 17;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;
    const NLM_F_REPLACE: u16 = 0x100;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const IFF_UP: u32 = 0x1;
    const IFF_RUNNING: u32 = 0x40;

    #[derive(Debug)]
    enum NlErr {
        Kernel(i32),
        Io(String),
        WriteBlocked(#[allow(dead_code)] u16),
    }

    pub struct NetnsRouteProgrammer {
        fd: RawFd,
        seq: u32,
        proto: u8,
        ns: veer_common::NetnsHandle,
        watched_ifaces: Vec<String>,
        if_indices: BTreeMap<String, u32>,
        dump_buf: Vec<u8>,
        strict_chk: bool,
        write_mode: WriteMode,
        blocked_writes: Arc<AtomicU64>,
    }

    impl Drop for NetnsRouteProgrammer {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    unsafe impl Send for NetnsRouteProgrammer {}

    fn open_nl_in_current_netns() -> Result<(RawFd, bool), String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(format!(
                "netlink socket failed: {}",
                std::io::Error::last_os_error()
            ));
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
            return Err(format!("netlink bind failed: {e}"));
        }
        Ok((fd, strict_ok))
    }

    fn open_nl_with_handle(ns: &veer_common::NetnsHandle) -> Result<(RawFd, bool), String> {
        ns.run(open_nl_in_current_netns)
    }

    /// P0-2: Opens a non-blocking `RTMGRP_LINK` multicast netlink socket inside `ns`
    /// for event-driven interface UP/DOWN detection (replacing 50 ms ioctl polling).
    pub fn open_link_events_with_handle(ns: &veer_common::NetnsHandle) -> Result<RawFd, String> {
        ns.run(move || -> Result<RawFd, String> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "link-event netlink socket failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = RTMGRP_LINK;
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
                return Err(format!("link-event netlink bind failed: {e}"));
            }
            Ok(fd)
        })
    }

    pub fn open_link_events_in_netns(netns: &str) -> Result<RawFd, String> {
        let ns = veer_common::NetnsHandle::open_checked(netns)?;
        open_link_events_with_handle(&ns)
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
                let is_up = mtype == RTM_NEWLINK
                    && (ifi_flags & IFF_UP) != 0
                    && (ifi_flags & IFF_RUNNING) != 0;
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
        pub fn open(
            netns: &str,
            proto: u8,
            sr_dev: &str,
            ifaces: &[String],
        ) -> Result<Self, String> {
            let ns = veer_common::NetnsHandle::open_checked(netns)?;
            Self::open_with_handle(ns, proto, sr_dev, ifaces)
        }

        pub fn open_with_handle(
            ns: veer_common::NetnsHandle,
            proto: u8,
            sr_dev: &str,
            ifaces: &[String],
        ) -> Result<Self, String> {
            let (fd, strict_chk) = open_nl_with_handle(&ns)?;
            let mut p = Self {
                fd,
                seq: 0,
                proto,
                ns,
                watched_ifaces: ifaces.to_vec(),
                if_indices: BTreeMap::new(),
                dump_buf: vec![0u8; 65536],
                strict_chk,
                write_mode: WriteMode::apply_scoped(vec![proto], true),
                blocked_writes: Arc::new(AtomicU64::new(0)),
            };
            p.refresh_if_indices()?;
            if !p.if_indices.contains_key(sr_dev) {
                return Err(format!(
                    "required SR device '{sr_dev}' missing in netns '{}'",
                    p.ns.name()
                ));
            }
            Ok(p)
        }

        /// Opens a netlink handle inside `ns` without requiring `sr0` to exist yet (for `veerctl doctor`).
        pub fn open_inspect_with_handle(
            ns: veer_common::NetnsHandle,
            proto: u8,
        ) -> Result<Self, String> {
            let (fd, strict_chk) = open_nl_with_handle(&ns)?;
            Ok(Self {
                fd,
                seq: 0,
                proto,
                ns,
                watched_ifaces: Vec::new(),
                if_indices: BTreeMap::new(),
                dump_buf: vec![0u8; 65536],
                strict_chk,
                write_mode: WriteMode::Blocked,
                blocked_writes: Arc::new(AtomicU64::new(0)),
            })
        }

        /// Opens a read-only netlink handle in `WriteMode::Blocked` with `watched_ifaces` cached
        /// (for `Observe` / `Simulate` modes where `sr0` may not yet exist and all mutations are blocked).
        pub fn open_readonly_with_handle(
            ns: veer_common::NetnsHandle,
            proto: u8,
            ifaces: &[String],
            blocked_writes: Arc<AtomicU64>,
        ) -> Result<Self, String> {
            let (fd, strict_chk) = open_nl_with_handle(&ns)?;
            let mut p = Self {
                fd,
                seq: 0,
                proto,
                ns,
                watched_ifaces: ifaces.to_vec(),
                if_indices: BTreeMap::new(),
                dump_buf: vec![0u8; 65536],
                strict_chk,
                write_mode: WriteMode::Blocked,
                blocked_writes,
            };
            let _ = p.refresh_if_indices();
            Ok(p)
        }

        pub fn set_write_mode(&mut self, mode: WriteMode, blocked_writes: Arc<AtomicU64>) {
            self.write_mode = mode;
            self.blocked_writes = blocked_writes;
        }

        pub fn write_mode(&self) -> &WriteMode {
            &self.write_mode
        }

        /// Lists all links `(ifname, ifindex, mtu, is_virtual)` visible on this netlink socket (`RTM_GETLINK`).
        /// Physical NICs lack `IFLA_LINKINFO` (and are not `lo`), whereas virtual devices (`veth`, `dummy`,
        /// `wireguard`, `vrf`, `gre`, `bridge`, etc.) carry `IFLA_LINKINFO`.
        pub fn list_all_links(&mut self) -> Result<Vec<(String, u32, u32, bool)>, String> {
            Ok(self
                .list_all_links_detailed()?
                .into_iter()
                .map(|l| (l.name, l.ifindex, l.mtu, l.is_virtual))
                .collect())
        }

        /// Lists all links with `IFLA_INFO_KIND` metadata (`gretap`, `ip6gretap`, `vxlan`, `l2tp`, etc.)
        /// via a read-only `RTM_GETLINK` dump inside the configured namespace.
        pub fn list_all_links_detailed(&mut self) -> Result<Vec<DetailedLinkInfo>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut req = [0u8; 32];
            req[0..4].copy_from_slice(&32u32.to_ne_bytes());
            req[4..6].copy_from_slice(&18u16.to_ne_bytes()); // RTM_GETLINK
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req[8..12].copy_from_slice(&target_seq.to_ne_bytes());
            if unsafe { libc::send(self.fd, req.as_ptr() as *const _, req.len(), 0) } < 0 {
                return Err(format!(
                    "RTM_GETLINK send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut links = Vec::new();
            let mut buf = vec![0u8; 65536];
            for _ in 0..128 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    return Err(format!(
                        "RTM_GETLINK recv failed/timeout: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mflags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        return Err("truncated RTM_GETLINK frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        return Err("RTM_GETLINK dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            return Err("RTM_GETLINK returned NLMSG_ERROR".to_string());
                        }
                        if mtype == RTM_NEWLINK && mlen >= 32 {
                            let ifi_type = u16::from_ne_bytes([buf[off + 18], buf[off + 19]]);
                            let ifi_index =
                                i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap())
                                    as u32;
                            let mut name = None;
                            let mut mtu = 0u32;
                            let mut has_linkinfo = false;
                            let mut kind = None;
                            let mut mac = None;
                            for (t, v) in parse_nlas(&buf[off + 32..off + mlen]) {
                                if t == IFLA_ADDRESS && v.len() == 6 {
                                    let mut arr = [0u8; 6];
                                    arr.copy_from_slice(v);
                                    mac = Some(arr);
                                } else if t == IFLA_IFNAME && !v.is_empty() {
                                    if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(v) {
                                        if let Ok(s) = cs.to_str() {
                                            name = Some(s.to_string());
                                        }
                                    }
                                } else if t == IFLA_MTU && v.len() == 4 {
                                    mtu = u32::from_ne_bytes(v.try_into().unwrap());
                                } else if t == IFLA_LINKINFO {
                                    has_linkinfo = true;
                                    for (lt, lv) in parse_nlas(v) {
                                        if lt == IFLA_INFO_KIND && !lv.is_empty() {
                                            if let Ok(cs) = std::ffi::CStr::from_bytes_until_nul(lv)
                                            {
                                                if let Ok(s) = cs.to_str() {
                                                    kind = Some(s.to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(nm) = name {
                                // ARPHRD_LOOPBACK = 772, ARPHRD_NONE = 65534 (tun/wg), ARPHRD_TUNNEL/IPGRE/SIT
                                let is_virtual = has_linkinfo
                                    || nm == "lo"
                                    || ifi_type == 772
                                    || ifi_type == 65534
                                    || ifi_type == 768
                                    || ifi_type == 769
                                    || ifi_type == 776
                                    || ifi_type == 778;
                                links.push(DetailedLinkInfo {
                                    name: nm,
                                    ifindex: ifi_index,
                                    mtu,
                                    is_virtual,
                                    kind,
                                    mac,
                                });
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(links);
                }
            }
            Err("RTM_GETLINK exceeded max frames".to_string())
        }

        /// Read-only `RTM_GETADDR` dump mapping `ifindex -> Vec<ObservedIfaceAddr>`
        /// for `veerctl doctor` #18 AC IP hygiene checks (zero writes).
        pub fn list_iface_addrs(
            &mut self,
        ) -> Result<BTreeMap<u32, Vec<ObservedIfaceAddr>>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            // 16 B nlmsghdr + 8 B struct ifaddrmsg (family=0 dumps AF_INET + AF_INET6).
            let mut req = [0u8; 24];
            req[0..4].copy_from_slice(&24u32.to_ne_bytes());
            req[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req[8..12].copy_from_slice(&target_seq.to_ne_bytes());
            if unsafe { libc::send(self.fd, req.as_ptr() as *const _, req.len(), 0) } < 0 {
                return Err(format!(
                    "RTM_GETADDR send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut out: BTreeMap<u32, Vec<ObservedIfaceAddr>> = BTreeMap::new();
            let mut buf = vec![0u8; 65536];
            for _ in 0..128 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    return Err(format!(
                        "RTM_GETADDR recv failed/timeout: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mflags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        return Err("truncated RTM_GETADDR frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        return Err("RTM_GETADDR dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            return Err("RTM_GETADDR returned NLMSG_ERROR".to_string());
                        }
                        if mtype == RTM_NEWADDR && mlen >= 24 {
                            let fam = buf[off + 16];
                            let plen = buf[off + 17];
                            let ifidx =
                                u32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap());
                            let mut local_bytes: Option<&[u8]> = None;
                            let mut addr_bytes: Option<&[u8]> = None;
                            for (t, v) in parse_nlas(&buf[off + 24..off + mlen]) {
                                if t == IFA_LOCAL {
                                    local_bytes = Some(v);
                                } else if t == IFA_ADDRESS {
                                    addr_bytes = Some(v);
                                }
                            }
                            let chosen = local_bytes.or(addr_bytes);
                            if let Some(raw) = chosen {
                                if fam == AF_INET_NL && raw.len() == 4 {
                                    let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                                    out.entry(ifidx).or_default().push(ObservedIfaceAddr {
                                        family: fam,
                                        addr: format!("{ip}/{plen}"),
                                        is_link_local: false,
                                    });
                                } else if fam == AF_INET6_NL && raw.len() == 16 {
                                    let b: [u8; 16] = raw.try_into().unwrap();
                                    let ip6 = Ipv6Addr::from(b);
                                    out.entry(ifidx).or_default().push(ObservedIfaceAddr {
                                        family: fam,
                                        addr: format!("{ip6}/{plen}"),
                                        is_link_local: ip6.is_unicast_link_local(),
                                    });
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(out);
                }
            }
            Err("RTM_GETADDR exceeded max frames".to_string())
        }

        pub fn reconnect(&mut self) -> Result<(), String> {
            if self.ns.name() == "<anon>" {
                return Err(
                    "refusing netlink reconnect on single-use anonymous probe handle".to_string(),
                );
            }
            let (new_fd, strict_chk) = open_nl_with_handle(&self.ns)?;
            unsafe {
                libc::close(self.fd);
            }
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
                return Err(format!(
                    "RTM_GETLINK send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut idxs = BTreeMap::new();
            let mut buf = vec![0u8; 32768];
            for _ in 0..32 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    return Err(format!(
                        "RTM_GETLINK recv failed/timeout: {}",
                        std::io::Error::last_os_error()
                    ));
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
                            let ifi_index =
                                i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap())
                                    as u32;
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
            if check_rtnetlink_write_allowed(&self.write_mode, msg_type, body).is_err() {
                self.blocked_writes.fetch_add(1, Ordering::Relaxed);
                return Err(NlErr::WriteBlocked(msg_type));
            }
            #[cfg(feature = "fault-inject")]
            if let Some(errno) = fault_inject::check_env(msg_type, body) {
                return Err(NlErr::Kernel(errno));
            }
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
                return Err(NlErr::Io(format!(
                    "send failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut resp = [0u8; 4096];
            for _ in 0..8 {
                let n = unsafe { libc::recv(self.fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
                if n < 20 {
                    return Err(NlErr::Io(format!(
                        "recv timeout/short ({n}): {}",
                        std::io::Error::last_os_error()
                    )));
                }
                let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
                let rseq = u32::from_ne_bytes([resp[8], resp[9], resp[10], resp[11]]);
                if rseq != target_seq {
                    // Discard stale/mismatched response (fixes Mythos C4 seq desync!).
                    continue;
                }
                if rtype == NLMSG_ERROR {
                    let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
                    return if errno == 0 {
                        Ok(())
                    } else {
                        Err(NlErr::Kernel(errno))
                    };
                }
                return Err(NlErr::Io(format!("unexpected netlink reply type {rtype}")));
            }
            Err(NlErr::Io(
                "no matching netlink ACK after 8 frames".to_string(),
            ))
        }

        pub fn ensure_v6_main_rule(
            &mut self,
            pref: u32,
            prefix: Ipv6Addr,
            len: u8,
        ) -> Result<(), String> {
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

        pub fn ensure_v4_fwmark_rule(
            &mut self,
            pref: u32,
            fwmark: u32,
            table_id: u32,
        ) -> Result<(), String> {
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
        pub fn ensure_v6_locator_route(
            &mut self,
            prefix: Ipv6Addr,
            len: u8,
            iface: &str,
        ) -> Result<(), String> {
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
                    push_nla(
                        &mut body,
                        RTA_ENCAP_TYPE,
                        &LWTUNNEL_ENCAP_SEG6.to_ne_bytes(),
                    );
                    let srh = encode_seg6_iptunnel_srh(*reduced, segs)?;
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, SEG6_IPTUNNEL_SRH, &srh);
                    });
                }
                EncapSpec::Mpls {
                    labels, gateway, ..
                } => {
                    push_nla(&mut body, RTA_GATEWAY, &gateway.octets());
                    push_nla(
                        &mut body,
                        RTA_ENCAP_TYPE,
                        &LWTUNNEL_ENCAP_MPLS.to_ne_bytes(),
                    );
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
            if self.write_mode.is_blocked() {
                self.blocked_writes
                    .fetch_add(routes.len() as u64, Ordering::Relaxed);
                return (0..routes.len())
                    .map(|_| Err("WriteBlocked(RTM_NEWROUTE)".to_string()))
                    .collect();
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
                if let Err(e) = check_rtnetlink_write_allowed(&self.write_mode, RTM_NEWROUTE, &body)
                {
                    self.blocked_writes.fetch_add(1, Ordering::Relaxed);
                    results[i] = Err(e);
                    continue;
                }
                #[cfg(feature = "fault-inject")]
                if let Some(errno) = fault_inject::check_env(RTM_NEWROUTE, &body) {
                    results[i] = Err(format!("Kernel({errno})"));
                    continue;
                }
                self.seq = self.seq.wrapping_add(1).max(1);
                let seq = self.seq;
                let total = (16 + body.len()) as u32;
                batch_pkt.extend_from_slice(&total.to_ne_bytes());
                batch_pkt.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
                batch_pkt.extend_from_slice(
                    &(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE).to_ne_bytes(),
                );
                batch_pkt.extend_from_slice(&seq.to_ne_bytes());
                batch_pkt.extend_from_slice(&0u32.to_ne_bytes());
                batch_pkt.extend_from_slice(&body);
                seq_to_idx.insert(seq, i);
            }
            if seq_to_idx.is_empty() {
                return results;
            }
            if unsafe { libc::send(self.fd, batch_pkt.as_ptr() as *const _, batch_pkt.len(), 0) }
                < 0
            {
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
                    let e = format!(
                        "batch recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    );
                    let _ = self.reconnect();
                    for &idx in seq_to_idx.values() {
                        if results[idx]
                            .as_ref()
                            .is_err_and(|s| s == "missing netlink ACK")
                        {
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
                            let errno =
                                i32::from_ne_bytes(resp[off + 16..off + 20].try_into().unwrap());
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
            if results
                .iter()
                .any(|r| r.as_ref().is_err_and(|s| s == "Kernel(-19)"))
            {
                // As in `install_route`: the retry must see a recreated interface's new index.
                let _ = self.refresh_if_indices();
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

        pub fn dump_managed_v4_routes(
            &mut self,
        ) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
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
                return Err(format!(
                    "netlink dump send failed: {}",
                    std::io::Error::last_os_error()
                ));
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
                    return Err(format!(
                        "netlink dump recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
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
                        let _ = self.reconnect();
                        return Err("netlink dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            let errno = if mlen >= 20 {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap())
                            } else {
                                -1
                            };
                            let _ = self.reconnect();
                            return Err(format!("netlink dump returned NLMSG_ERROR errno={errno}"));
                        }
                        if mtype == RTM_NEWROUTE && mlen >= 28 {
                            let msg = &buf[off + 16..off + mlen];
                            if msg[5] == self.proto && family == libc::AF_INET as u8 {
                                if let Some(obs) = parse_v4_route_msg(msg) {
                                    out.insert(obs.key.clone(), obs);
                                }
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
            check_observed_v4_route(desired, expected_oif, &routes)
        }

        /// Verifies a `DesiredRoute` against an already-fetched kernel dump (deep audit: oif + mtu + encap).
        pub fn verify_route_in_dump(
            &self,
            desired: &DesiredRoute,
            routes: &BTreeMap<RouteKey, ObservedRoute>,
        ) -> Result<(), String> {
            let expected_oif = self.ifindex(&desired.oif_name)?;
            check_observed_v4_route(desired, expected_oif, routes)
        }

        /// P1-3: Verifies multiple desired routes using at most one filtered dump per unique `table_id`.
        pub fn verify_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            let mut table_dumps: BTreeMap<u32, Result<BTreeMap<RouteKey, ObservedRoute>, String>> =
                BTreeMap::new();
            for r in routes {
                if let std::collections::btree_map::Entry::Vacant(e) = table_dumps.entry(r.table_id)
                {
                    e.insert(self.dump_managed_v4_routes_in_table(Some(r.table_id)));
                }
            }
            routes
                .iter()
                .map(|r| {
                    let expected_oif = self.ifindex(&r.oif_name)?;
                    let tbl = table_dumps[&r.table_id].as_ref().map_err(Clone::clone)?;
                    check_observed_v4_route(r, expected_oif, tbl)
                })
                .collect()
        }

        /// Deletes a specific protocol-owned IPv6 route (`-ESRCH` is treated as idempotent success).
        pub fn delete_v6_route(
            &mut self,
            key: &RouteKeyV6,
            proto: u8,
            scope: u8,
        ) -> Result<(), String> {
            self.delete_v6_route_with_metric(key, proto, scope, None)
        }

        /// Deletes a specific protocol-owned IPv6 route with optional exact `RTA_PRIORITY` (metric).
        pub fn delete_v6_route_with_metric(
            &mut self,
            key: &RouteKeyV6,
            proto: u8,
            scope: u8,
            metric: Option<u32>,
        ) -> Result<(), String> {
            validate_rollback_protos(&[proto])?;
            let dbody = encode_v6_delroute_body(key, proto, scope, metric);
            match self.send_and_ack(RTM_DELROUTE, 0, &dbody) {
                Ok(()) | Err(NlErr::Kernel(-3)) => Ok(()),
                Err(e) => Err(format!("v6 delete {key:?}: {e:?}")),
            }
        }

        /// Atomic rollback of all routes (v4/v6/MPLS), policy rules, and nexthop objects tagged with `self.proto`.
        pub fn rollback_all(&mut self) -> Result<usize, String> {
            self.rollback_protos(&[self.proto])
        }

        /// Rolls back all routes (v4/v6/MPLS), policy rules (v4/v6), and nexthop objects matching any
        /// protocol ID in `protos`. Refuses reserved protocol IDs (`<= 15`, protecting `RTPROT_STATIC = 4`).
        pub fn rollback_protos(&mut self, protos: &[u8]) -> Result<usize, String> {
            validate_rollback_protos(protos)?;
            let saved_proto = self.proto;
            let res = (|| -> Result<usize, String> {
                let mut removed = 0usize;
                for &proto in protos {
                    self.proto = proto;
                    // 1) IPv4 routes across all tables
                    let v4 = self.dump_managed_v4_routes()?;
                    for (key, obs) in &v4 {
                        self.delete_route_with_scope(key, obs.scope)?;
                        removed += 1;
                    }
                    // 2) IPv6 routes via strict dump_v6_routes, plus MPLS routes owned by proto
                    let v6 = self.dump_v6_routes(proto, None)?;
                    for (key, obs) in &v6 {
                        self.delete_v6_route_with_metric(key, proto, obs.scope, obs.metric)?;
                        removed += 1;
                    }
                    removed += self.rollback_mpls_routes()?;
                    // 3) Policy rules owned by proto (v4 & v6) via exact dump_rules + delete_rule
                    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                        let rules = self.dump_rules(fam, Some(proto))?;
                        for r in &rules {
                            self.delete_rule(r)?;
                            removed += 1;
                        }
                    }
                    // 4) Nexthop objects owned by proto (RTM_GETNEXTHOP / RTM_DELNEXTHOP)
                    removed += self.rollback_nexthops_for_proto(proto)?;
                }
                Ok(removed)
            })();
            self.proto = saved_proto;
            res
        }

        /// Dumps IPv4 or IPv6 FIB policy rules (`RTM_GETRULE`), optionally filtered by `FRA_PROTOCOL`.
        pub fn dump_rules(
            &mut self,
            family: u8,
            proto_filter: Option<u8>,
        ) -> Result<Vec<ObservedRule>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut body = vec![0u8; 12];
            body[0] = family;
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&RTM_GETRULE.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt.extend_from_slice(&target_seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(&body);
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!(
                    "RTM_GETRULE send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut out = Vec::new();
            for _ in 0..32 {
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
                    return Err(format!(
                        "RTM_GETRULE recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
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
                        return Err("truncated RTM_GETRULE frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        let _ = self.reconnect();
                        return Err("RTM_GETRULE interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            let errno = if mlen >= 20 {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap())
                            } else {
                                -1
                            };
                            let _ = self.reconnect();
                            return Err(format!("RTM_GETRULE returned NLMSG_ERROR errno={errno}"));
                        }
                        if mtype == RTM_NEWRULE && mlen >= 28 {
                            if let Some(rule) =
                                parse_rule_msg(&buf[off + 16..off + 28], &buf[off + 28..off + mlen])
                            {
                                if proto_filter.is_none_or(|p| rule.proto == p) {
                                    out.push(rule);
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(out);
                }
            }
            Err("RTM_GETRULE exceeded frame limit".to_string())
        }

        /// Deletes a specific protocol-owned FIB policy rule (refuses reserved `proto <= 15`).
        pub fn delete_rule(&mut self, rule: &ObservedRule) -> Result<(), String> {
            validate_rollback_protos(&[rule.proto])?;
            let mut body = vec![0u8; 12];
            body[0] = rule.family;
            body[1] = rule.dst_len;
            body[4] = RT_TABLE_UNSPEC;
            body[7] = 1; // FR_ACT_TO_TBL
            if let Some(pref) = rule.priority {
                push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            }
            if let Some(mark) = rule.fwmark {
                push_nla(&mut body, FRA_FWMARK, &mark.to_ne_bytes());
            }
            push_nla(&mut body, FRA_TABLE, &rule.table_id.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[rule.proto]);
            if let Some(v4) = rule.dst_v4 {
                push_nla(&mut body, FRA_DST, &v4.octets());
            } else if let Some(v6) = rule.dst_v6 {
                push_nla(&mut body, FRA_DST, &v6.octets());
            }
            match self.send_and_ack(RTM_DELRULE, 0, &body) {
                Ok(()) | Err(NlErr::Kernel(-2)) | Err(NlErr::Kernel(-3)) => Ok(()),
                Err(e) => Err(format!("delete_rule {rule:?}: {e:?}")),
            }
        }

        pub fn ensure_v6_table_rule(
            &mut self,
            pref: u32,
            prefix: Ipv6Addr,
            len: u8,
            table_id: u32,
            proto: u8,
        ) -> Result<(), String> {
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = len;
            body[4] = RT_TABLE_UNSPEC;
            body[7] = 1; // FR_ACT_TO_TBL
            push_nla(&mut body, FRA_PRIORITY, &pref.to_ne_bytes());
            push_nla(&mut body, FRA_TABLE, &table_id.to_ne_bytes());
            push_nla(&mut body, FRA_PROTOCOL, &[proto]);
            push_nla(&mut body, FRA_DST, &prefix.octets());
            match self.send_and_ack(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &body) {
                Ok(()) | Err(NlErr::Kernel(-17)) => Ok(()), // -EEXIST
                Err(e) => Err(format!("{e:?}")),
            }
        }

        pub fn install_v6_route(&mut self, route: &DesiredV6Route) -> Result<(), String> {
            let (rtm_type, scope) = match route.action {
                RouteActionV6::Unicast => (RTN_UNICAST, RT_SCOPE_UNIVERSE),
                RouteActionV6::Unreachable => (RTN_UNREACHABLE, RT_SCOPE_UNIVERSE),
                RouteActionV6::Blackhole => (RTN_BLACKHOLE, RT_SCOPE_NOWHERE),
            };
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            body[1] = route.prefix_len;
            body[4] = RT_TABLE_UNSPEC;
            body[5] = route.proto;
            body[6] = scope;
            body[7] = rtm_type;
            push_nla(&mut body, RTA_TABLE, &route.table_id.to_ne_bytes());
            push_nla(&mut body, RTA_DST, &route.dst.octets());
            if let Some(ref oif_name) = route.oif_name {
                let oif = match self.ifindex(oif_name) {
                    Ok(i) => i,
                    Err(_) => {
                        self.refresh_if_indices()?;
                        self.ifindex(oif_name)?
                    }
                };
                push_nla(&mut body, RTA_OIF, &oif.to_ne_bytes());
            }
            if let Some(gw) = route.gateway {
                push_nla(&mut body, RTA_GATEWAY, &gw.octets());
            }
            if let Some(metric) = route.metric {
                push_nla(&mut body, RTA_PRIORITY, &metric.to_ne_bytes());
            }
            if let Some(nh_id) = route.nexthop_id {
                push_nla(&mut body, RTA_NH_ID, &nh_id.to_ne_bytes());
            }
            if let Some(mtu) = route.mtu {
                push_nested_nla(&mut body, RTA_METRICS, |m| {
                    push_nla(m, RTAX_MTU, &mtu.to_ne_bytes());
                });
            }
            match &route.encap {
                EncapSpecV6::None => {}
                EncapSpecV6::Seg6 { reduced, segs } => {
                    push_nla(
                        &mut body,
                        RTA_ENCAP_TYPE,
                        &LWTUNNEL_ENCAP_SEG6.to_ne_bytes(),
                    );
                    let srh = encode_seg6_iptunnel_srh(*reduced, segs)?;
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        push_nla(e, SEG6_IPTUNNEL_SRH, &srh);
                    });
                }
                EncapSpecV6::Seg6Local(spec) => {
                    push_nla(
                        &mut body,
                        RTA_ENCAP_TYPE,
                        &LWTUNNEL_ENCAP_SEG6_LOCAL.to_ne_bytes(),
                    );
                    let local_nlas = encode_seg6_local_nlas(spec)?;
                    push_nested_nla(&mut body, RTA_ENCAP, |e| {
                        e.extend_from_slice(&local_nlas);
                    });
                }
            }
            match self.send_and_ack(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body) {
                Ok(()) => Ok(()),
                Err(NlErr::Kernel(-19)) => {
                    self.refresh_if_indices()?;
                    Err("netlink v6 ENODEV (ifindex cache refreshed)".to_string())
                }
                Err(NlErr::Io(msg)) => {
                    let _ = self.reconnect();
                    Err(msg)
                }
                Err(e) => Err(format!("{e:?}")),
            }
        }

        /// Read-only dump of the prefixes that this namespace delivers locally: routes of type
        /// `local`, `broadcast` (IPv4) and `anycast` (IPv6) in every table, VRF tables included.
        /// One unfiltered dump per address family is made and the route types are filtered here.
        pub fn dump_local_prefixes(&mut self) -> Result<LocalPrefixes, String> {
            let mut out = LocalPrefixes::default();
            for family in [AF_INET_NL, AF_INET6_NL] {
                if let Err(e) = self.dump_routes_of_type(family, None, &mut out) {
                    // Replies of the failed dump may still be queued on the socket.
                    let _ = self.reconnect();
                    return Err(format!("local route dump: {e}"));
                }
            }
            Ok(out)
        }

        fn dump_routes_of_type(
            &mut self,
            family: u8,
            rt_type: Option<u8>,
            out: &mut LocalPrefixes,
        ) -> Result<(), String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut pkt = [0u8; 28];
            pkt[0..4].copy_from_slice(&28u32.to_ne_bytes());
            pkt[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
            pkt[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt[8..12].copy_from_slice(&target_seq.to_ne_bytes());
            pkt[16] = family;
            if self.strict_chk {
                pkt[16 + 7] = rt_type.unwrap_or(0);
            }
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!("send failed: {}", std::io::Error::last_os_error()));
            }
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
                    return Err(format!(
                        "recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let buf = &self.dump_buf;
                let tot = n as usize;
                let mut off = 0usize;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mflags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        return Err("truncated frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        return Err("interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        let errno = || {
                            (mlen >= 20).then(|| {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap())
                            })
                        };
                        match mtype {
                            // A dump that failed half-way ends with its error in NLMSG_DONE.
                            NLMSG_DONE => match errno() {
                                Some(e) if e != 0 => return Err(format!("ended with errno={e}")),
                                _ => return Ok(()),
                            },
                            // A kernel without IPv6 (`ipv6.disable=1`, as an SR-MPLS node may run)
                            // has no handler for the family, and no IPv6 address either.
                            NLMSG_ERROR
                                if family == AF_INET6_NL
                                    && matches!(errno(), Some(e) if e == -libc::EOPNOTSUPP || e == -libc::EAFNOSUPPORT) =>
                            {
                                return Ok(())
                            }
                            NLMSG_ERROR => return Err(format!("errno={:?}", errno())),
                            RTM_NEWROUTE => {
                                let msg = &buf[off + 16..off + mlen];
                                if let Some(rt_type) = rt_type {
                                    out.push_route(msg, rt_type);
                                } else {
                                    out.push_local_route(msg, family);
                                }
                            }
                            _ => {}
                        }
                    }
                    off += align4(mlen);
                }
            }
            Err("exceeded frame limit".to_string())
        }

        pub fn dump_v6_routes(
            &mut self,
            proto: u8,
            table_id: Option<u32>,
        ) -> Result<BTreeMap<RouteKeyV6, ObservedV6Route>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut body = vec![0u8; 12];
            body[0] = libc::AF_INET6 as u8;
            if self.strict_chk {
                body[5] = proto;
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
                return Err(format!(
                    "netlink v6 dump send failed: {}",
                    std::io::Error::last_os_error()
                ));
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
                    return Err(format!(
                        "netlink v6 dump recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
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
                        return Err("truncated netlink v6 dump frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        let _ = self.reconnect();
                        return Err("netlink v6 dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            let errno = if mlen >= 20 {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap())
                            } else {
                                -1
                            };
                            let _ = self.reconnect();
                            return Err(format!(
                                "netlink v6 dump returned NLMSG_ERROR errno={errno}"
                            ));
                        }
                        if mtype == RTM_NEWROUTE && mlen >= 28 {
                            let rtm = &buf[off + 16..off + 28];
                            if rtm[5] == proto {
                                let prefix_len = rtm[1];
                                let scope = rtm[6];
                                let rtm_type = rtm[7];
                                let mut tid = rtm[4] as u32;
                                let mut dst = Ipv6Addr::UNSPECIFIED;
                                let mut oif_index = 0u32;
                                let mut gateway = None;
                                let mut mtu = None;
                                let mut metric = None;
                                let mut nexthop_id = None;
                                let mut encap_type = None;
                                let mut encap_raw: Option<&[u8]> = None;
                                let mut seg6_mode = None;
                                let mut seg6_segs = Vec::new();
                                let mut seg6_local = None;
                                for (t, v) in parse_nlas(&buf[off + 28..off + mlen]) {
                                    match t {
                                        RTA_TABLE if v.len() == 4 => {
                                            tid = u32::from_ne_bytes(v.try_into().unwrap())
                                        }
                                        RTA_DST if v.len() == 16 => {
                                            let b: [u8; 16] = v.try_into().unwrap();
                                            dst = Ipv6Addr::from(b);
                                        }
                                        RTA_GATEWAY if v.len() == 16 => {
                                            let b: [u8; 16] = v.try_into().unwrap();
                                            gateway = Some(Ipv6Addr::from(b));
                                        }
                                        RTA_OIF if v.len() == 4 => {
                                            oif_index = u32::from_ne_bytes(v.try_into().unwrap())
                                        }
                                        RTA_PRIORITY if v.len() == 4 => {
                                            metric = Some(u32::from_ne_bytes(v.try_into().unwrap()))
                                        }
                                        RTA_NH_ID if v.len() == 4 => {
                                            nexthop_id =
                                                Some(u32::from_ne_bytes(v.try_into().unwrap()))
                                        }
                                        RTA_METRICS => {
                                            for (mt, mv) in parse_nlas(v) {
                                                if mt == RTAX_MTU && mv.len() == 4 {
                                                    mtu = Some(u32::from_ne_bytes(
                                                        mv.try_into().unwrap(),
                                                    ));
                                                }
                                            }
                                        }
                                        RTA_ENCAP_TYPE if v.len() == 2 => {
                                            encap_type = Some(u16::from_ne_bytes([v[0], v[1]]))
                                        }
                                        RTA_ENCAP => encap_raw = Some(v),
                                        _ => {}
                                    }
                                }
                                if let Some(v) = encap_raw {
                                    if encap_type == Some(LWTUNNEL_ENCAP_SEG6_LOCAL) {
                                        seg6_local = parse_seg6_local_nlas(v);
                                    } else if encap_type == Some(LWTUNNEL_ENCAP_SEG6) {
                                        for (et, ev) in parse_nlas(v) {
                                            if et == SEG6_IPTUNNEL_SRH && ev.len() >= 12 {
                                                seg6_mode = Some(u32::from_ne_bytes(
                                                    ev[0..4].try_into().unwrap(),
                                                ));
                                                if let Some(parsed) = parse_raw_srh(&ev[4..]) {
                                                    seg6_segs = parsed;
                                                }
                                            }
                                        }
                                    }
                                }
                                if table_id.is_none_or(|want| want == tid) {
                                    let key = RouteKeyV6 {
                                        table_id: tid,
                                        dst,
                                        prefix_len,
                                    };
                                    out.insert(
                                        key.clone(),
                                        ObservedV6Route {
                                            key,
                                            proto,
                                            rtm_type,
                                            scope,
                                            oif_index,
                                            gateway,
                                            mtu,
                                            metric,
                                            nexthop_id,
                                            encap_type,
                                            seg6_mode,
                                            seg6_segs,
                                            seg6_local,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(out);
                }
            }
            Err("netlink v6 dump exceeded frame limit".to_string())
        }

        pub fn verify_v6_route(&mut self, desired: &DesiredV6Route) -> Result<(), String> {
            let expected_oif = match desired.oif_name {
                Some(ref name) => Some(self.ifindex(name)?),
                None => None,
            };
            let routes = self.dump_v6_routes(desired.proto, Some(desired.table_id))?;
            check_observed_v6_route(desired, expected_oif, &routes)
        }

        /// F2: Verifies multiple desired IPv6 routes using at most ONE kernel dump per distinct
        /// `(proto, table_id)`, preserving per-route verification diagnostics.
        pub fn verify_v6_routes_batch(
            &mut self,
            routes: &[DesiredV6Route],
        ) -> Vec<Result<(), String>> {
            if routes.is_empty() {
                return Vec::new();
            }
            let mut dumps: BTreeMap<
                (u8, u32),
                Result<BTreeMap<RouteKeyV6, ObservedV6Route>, String>,
            > = BTreeMap::new();
            let mut oifs: Vec<Result<Option<u32>, String>> = Vec::with_capacity(routes.len());
            for r in routes {
                let oif_res = match r.oif_name {
                    Some(ref name) => self.ifindex(name).map(Some),
                    None => Ok(None),
                };
                oifs.push(oif_res);
                let key = (r.proto, r.table_id);
                if let std::collections::btree_map::Entry::Vacant(e) = dumps.entry(key) {
                    e.insert(self.dump_v6_routes(r.proto, Some(r.table_id)));
                }
            }
            check_observed_v6_routes_batch(routes, &oifs, &dumps)
        }

        /// Installs or atomically replaces an IPv6 nexthop object (`RTM_NEWNEXTHOP`, `struct nhmsg` = 8 B).
        pub fn install_nexthop_v6(&mut self, nh: &NexthopV6Spec) -> Result<(), String> {
            let oif = match self.ifindex(&nh.oif_name) {
                Ok(i) => i,
                Err(_) => {
                    self.refresh_if_indices()?;
                    self.ifindex(&nh.oif_name)?
                }
            };
            let mut body = vec![0u8; 8];
            body[0] = libc::AF_INET6 as u8;
            body[1] = RT_SCOPE_UNIVERSE;
            body[2] = nh.proto;
            push_nla(&mut body, NHA_ID, &nh.id.to_ne_bytes());
            push_nla(&mut body, NHA_OIF, &oif.to_ne_bytes());
            if let Some(gw) = nh.gateway {
                push_nla(&mut body, NHA_GATEWAY, &gw.octets());
            }
            self.send_and_ack(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, &body)
                .map_err(|e| format!("{e:?}"))
        }

        /// Installs or atomically replaces a shared PIC SRv6 encap nexthop object (`A5`).
        pub fn install_pic_seg6_nexthop(
            &mut self,
            id: u32,
            proto: u8,
            oif_name: &str,
            reduced: bool,
            segs: &[Ipv6Addr],
        ) -> Result<(), String> {
            let oif = match self.ifindex(oif_name) {
                Ok(i) => i,
                Err(_) => {
                    self.refresh_if_indices()?;
                    self.ifindex(oif_name)?
                }
            };
            let srh = encode_seg6_iptunnel_srh(reduced, segs)?;
            let mut body = vec![0u8; 8];
            body[0] = libc::AF_INET as u8;
            body[1] = RT_SCOPE_UNIVERSE;
            body[2] = proto;
            push_nla(&mut body, NHA_ID, &id.to_ne_bytes());
            push_nla(&mut body, NHA_OIF, &oif.to_ne_bytes());
            push_nla(
                &mut body,
                NHA_ENCAP_TYPE,
                &LWTUNNEL_ENCAP_SEG6.to_ne_bytes(),
            );
            push_nested_nla(&mut body, NHA_ENCAP, |enc| {
                push_nla(enc, SEG6_IPTUNNEL_SRH, &srh);
            });
            self.send_and_ack(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, &body)
                .map_err(|e| format!("{e:?}"))
        }

        /// Startup Apply-mode capability probe (`A5`): confirms whether the running kernel
        /// permits `LWTUNNEL_ENCAP_SEG6` on `RTM_NEWNEXTHOP` objects inside the isolated netns.
        /// Uses `NLM_F_CREATE | NLM_F_EXCL` so a foreign nexthop at `PROBE_NH_ID` is never
        /// overwritten, and deletes ONLY when this probe created it (`P2-16`).
        pub fn probe_pic_seg6_nexthop_support(
            &mut self,
            oif_name: &str,
            proto: u8,
            test_seg: Ipv6Addr,
        ) -> bool {
            const PROBE_NH_ID: u32 = 0x00FF_FFFE;
            let Ok(oif) = self.ifindex(oif_name) else {
                return false;
            };
            let Ok(srh) = encode_seg6_iptunnel_srh(true, &[test_seg]) else {
                return false;
            };
            let mut body = vec![0u8; 8];
            body[0] = libc::AF_INET as u8;
            body[1] = RT_SCOPE_UNIVERSE;
            body[2] = proto;
            push_nla(&mut body, NHA_ID, &PROBE_NH_ID.to_ne_bytes());
            push_nla(&mut body, NHA_OIF, &oif.to_ne_bytes());
            push_nla(
                &mut body,
                NHA_ENCAP_TYPE,
                &LWTUNNEL_ENCAP_SEG6.to_ne_bytes(),
            );
            push_nested_nla(&mut body, NHA_ENCAP, |enc| {
                push_nla(enc, SEG6_IPTUNNEL_SRH, &srh);
            });
            let created = self
                .send_and_ack(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_EXCL, &body)
                .is_ok();
            if created {
                let _ = self.delete_nexthop(PROBE_NH_ID, proto);
            }
            created
        }

        /// Installs or atomically replaces a resilient nexthop group (`NEXTHOP_GRP_TYPE_RES`).
        pub fn install_resilient_nh_group(
            &mut self,
            grp: &ResilientNhGroupSpec,
        ) -> Result<(), String> {
            if grp.members.is_empty() {
                return Err("resilient nexthop group requires at least one member".to_string());
            }
            let mut body = vec![0u8; 8];
            body[2] = grp.proto; // nh_protocol
            push_nla(&mut body, NHA_ID, &grp.id.to_ne_bytes());
            let mut members_bytes = Vec::with_capacity(grp.members.len() * 8);
            for &(nh_id, weight) in &grp.members {
                members_bytes.extend_from_slice(&nh_id.to_ne_bytes());
                members_bytes.push(weight);
                members_bytes.extend_from_slice(&[0u8; 3]);
            }
            push_nla(&mut body, NHA_GROUP, &members_bytes);
            push_nla(
                &mut body,
                NHA_GROUP_TYPE,
                &NEXTHOP_GRP_TYPE_RES.to_ne_bytes(),
            );
            push_nested_nla(&mut body, NHA_RES_GROUP, |rg| {
                push_nla(rg, NHA_RES_GROUP_BUCKETS, &grp.buckets.to_ne_bytes());
            });
            self.send_and_ack(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_REPLACE, &body)
                .map_err(|e| format!("{e:?}"))
        }

        /// Dumps nexthop object IDs tagged with `nh_protocol == proto`.
        pub fn dump_nexthops_for_proto(&mut self, proto: u8) -> Result<Vec<u32>, String> {
            Ok(self
                .dump_nexthops_detailed_for_proto(proto)?
                .into_keys()
                .collect())
        }

        /// Dumps `(oif_index, gateway)` for all nexthop objects tagged with `nh_protocol == proto`.
        pub fn dump_nexthops_detailed_for_proto(
            &mut self,
            proto: u8,
        ) -> Result<BTreeMap<u32, (u32, Option<Ipv6Addr>)>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let body = [0u8; 8]; // struct nhmsg
            let total = (16 + body.len()) as u32;
            let mut pkt = Vec::with_capacity(total as usize);
            pkt.extend_from_slice(&total.to_ne_bytes());
            pkt.extend_from_slice(&RTM_GETNEXTHOP.to_ne_bytes());
            pkt.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            pkt.extend_from_slice(&target_seq.to_ne_bytes());
            pkt.extend_from_slice(&0u32.to_ne_bytes());
            pkt.extend_from_slice(&body);
            if unsafe { libc::send(self.fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
                return Err(format!(
                    "RTM_GETNEXTHOP dump send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut out = BTreeMap::new();
            let mut buf = vec![0u8; 32768];
            for _ in 0..64 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    let _ = self.reconnect();
                    return Err(format!(
                        "RTM_GETNEXTHOP dump recv failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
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
                        return Err("truncated RTM_GETNEXTHOP dump frame".to_string());
                    }
                    if (mflags & NLM_F_DUMP_INTR) != 0 {
                        let _ = self.reconnect();
                        return Err("RTM_GETNEXTHOP dump interrupted (NLM_F_DUMP_INTR)".to_string());
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if mtype == NLMSG_ERROR {
                            let errno = if mlen >= 20 {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap())
                            } else {
                                -1
                            };
                            if errno == -libc::EOPNOTSUPP {
                                return Ok(BTreeMap::new());
                            }
                            let _ = self.reconnect();
                            return Err(format!(
                                "RTM_GETNEXTHOP dump returned NLMSG_ERROR errno={errno}"
                            ));
                        }
                        if mtype == RTM_NEWNEXTHOP && mlen >= 24 {
                            let nhm = &buf[off + 16..off + 24];
                            if nhm[2] == proto {
                                let mut id = None;
                                let mut oif = 0u32;
                                let mut gw = None;
                                for (t, v) in parse_nlas(&buf[off + 24..off + mlen]) {
                                    match t {
                                        NHA_ID if v.len() == 4 => {
                                            id = Some(u32::from_ne_bytes(v.try_into().unwrap()));
                                        }
                                        NHA_OIF if v.len() == 4 => {
                                            oif = u32::from_ne_bytes(v.try_into().unwrap());
                                        }
                                        NHA_GATEWAY if v.len() == 16 => {
                                            let b: [u8; 16] = v.try_into().unwrap();
                                            gw = Some(Ipv6Addr::from(b));
                                        }
                                        _ => {}
                                    }
                                }
                                if let Some(nh_id) = id {
                                    out.insert(nh_id, (oif, gw));
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    return Ok(out);
                }
            }
            let _ = self.reconnect();
            Err("RTM_GETNEXTHOP dump exceeded frame limit".to_string())
        }

        /// Verifies via kernel read-back (2PC) that IPv6 nexthop `nh` exists with exact `proto`,
        /// `oif`, and `gateway`.
        pub fn verify_nexthop_v6(&mut self, nh: &NexthopV6Spec) -> Result<(), String> {
            let expected_oif = match self.ifindex(&nh.oif_name) {
                Ok(i) => i,
                Err(_) => {
                    self.refresh_if_indices()?;
                    self.ifindex(&nh.oif_name)?
                }
            };
            let obs = self.dump_nexthops_detailed_for_proto(nh.proto)?;
            let Some(&(got_oif, got_gw)) = obs.get(&nh.id) else {
                return Err(format!(
                    "read-back missing nexthop id={} proto={}",
                    nh.id, nh.proto
                ));
            };
            if got_oif != expected_oif {
                return Err(format!(
                    "nexthop id={} oif mismatch: expected {} ({}), got {}",
                    nh.id, expected_oif, nh.oif_name, got_oif
                ));
            }
            if got_gw != nh.gateway {
                return Err(format!(
                    "nexthop id={} gateway mismatch: expected {:?}, got {:?}",
                    nh.id, nh.gateway, got_gw
                ));
            }
            Ok(())
        }

        /// Deletes a single protocol-owned nexthop object (`RTM_DELNEXTHOP`).
        /// Note: Linux `nh_valid_get_del_req` requires all fields in `struct nhmsg` to be 0
        /// (non-zero `nh_protocol` returns `-EINVAL`); protocol ownership is verified by
        /// `validate_rollback_protos` and `dump_nexthops_for_proto` before calling this.
        pub fn delete_nexthop(&mut self, id: u32, proto: u8) -> Result<(), String> {
            validate_rollback_protos(&[proto])?;
            let mut dbody = vec![0u8; 8];
            push_nla(&mut dbody, NHA_ID, &id.to_ne_bytes());
            match self.send_and_ack(RTM_DELNEXTHOP, 0, &dbody) {
                Ok(()) | Err(NlErr::Kernel(-2)) | Err(NlErr::Kernel(-3)) => Ok(()),
                Err(e) => Err(format!("delete_nexthop id={id} proto={proto}: {e:?}")),
            }
        }

        fn rollback_nexthops_for_proto(&mut self, proto: u8) -> Result<usize, String> {
            let ids = self.dump_nexthops_for_proto(proto)?;
            let mut cnt = 0usize;
            for id in ids {
                self.delete_nexthop(id, proto)?;
                cnt += 1;
            }
            Ok(cnt)
        }

        fn rollback_mpls_routes(&mut self) -> Result<usize, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            let mut body = vec![0u8; 12];
            body[0] = AF_MPLS;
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
            let mut to_del: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut buf = vec![0u8; 65536];
            for _ in 0..32 {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if n <= 0 {
                    break;
                }
                let mut off = 0usize;
                let tot = n as usize;
                let mut done = false;
                while off + 16 <= tot {
                    let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    let mtype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                    let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if mlen < 16 || off + mlen > tot {
                        break;
                    }
                    if mseq == target_seq {
                        if mtype == NLMSG_DONE || mtype == NLMSG_ERROR {
                            done = true;
                            break;
                        }
                        if mtype == RTM_NEWROUTE && mlen >= 28 {
                            let rtm = &buf[off + 16..off + 28];
                            // A family with no handler is answered with an all-family dump.
                            if rtm[0] == AF_MPLS && rtm[5] == self.proto {
                                for (t, v) in parse_nlas(&buf[off + 28..off + mlen]) {
                                    if t == RTA_DST {
                                        to_del.push((rtm[1], v.to_vec()));
                                    }
                                }
                            }
                        }
                    }
                    off += align4(mlen);
                }
                if done {
                    break;
                }
            }
            let mut cnt = 0usize;
            for (plen, label) in to_del {
                let dbody = encode_mpls_delroute_body(plen, self.proto, &label);
                match self.send_and_ack(RTM_DELROUTE, 0, &dbody) {
                    Ok(()) => cnt += 1,
                    Err(NlErr::Kernel(-2)) | Err(NlErr::Kernel(-3)) => {}
                    Err(e) => {
                        return Err(format!(
                            "rollback mpls route proto={} failed: {e:?}",
                            self.proto
                        ));
                    }
                }
            }
            Ok(cnt)
        }
    }

    fn create_link_in_current(
        fd: RawFd,
        seq: &mut u32,
        name: &str,
        kind: &str,
        vrf_table: Option<u32>,
    ) -> Result<(), String> {
        *seq = seq.wrapping_add(1).max(1);
        let target_seq = *seq;
        // struct ifinfomsg = 16 bytes
        let mut body = vec![0u8; 16];
        // ifi_flags = IFF_UP, ifi_change = IFF_UP
        body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
        body[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
        let mut nm = name.as_bytes().to_vec();
        nm.push(0);
        push_nla(&mut body, IFLA_IFNAME, &nm);
        let mut kn = kind.as_bytes().to_vec();
        kn.push(0);
        push_nested_nla(&mut body, IFLA_LINKINFO, |li| {
            push_nla(li, IFLA_INFO_KIND, &kn);
            if let Some(tid) = vrf_table {
                push_nested_nla(li, IFLA_INFO_DATA, |d| {
                    push_nla(d, IFLA_VRF_TABLE, &tid.to_ne_bytes());
                });
            }
        });
        let total = (16 + body.len()) as u32;
        let mut pkt = Vec::with_capacity(total as usize);
        pkt.extend_from_slice(&total.to_ne_bytes());
        pkt.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
        pkt.extend_from_slice(
            &(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes(),
        );
        pkt.extend_from_slice(&target_seq.to_ne_bytes());
        pkt.extend_from_slice(&0u32.to_ne_bytes());
        pkt.extend_from_slice(&body);
        if unsafe { libc::send(fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
            return Err(format!(
                "RTM_NEWLINK({name}) send failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut resp = [0u8; 4096];
        for _ in 0..8 {
            let n = unsafe { libc::recv(fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
            if n < 20 {
                return Err(format!(
                    "RTM_NEWLINK({name}) recv failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
            let rseq = u32::from_ne_bytes(resp[8..12].try_into().unwrap());
            if rseq != target_seq {
                continue;
            }
            if rtype == NLMSG_ERROR {
                let errno = i32::from_ne_bytes(resp[16..20].try_into().unwrap());
                return if errno == 0 {
                    Ok(())
                } else {
                    Err(format!("RTM_NEWLINK({name}, {kind}) errno={errno}"))
                };
            }
        }
        Err(format!("RTM_NEWLINK({name}) no ACK"))
    }

    fn add_v4_addr_in_current(
        fd: RawFd,
        seq: &mut u32,
        ifindex: u32,
        addr: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<(), String> {
        *seq = seq.wrapping_add(1).max(1);
        let target_seq = *seq;
        // struct ifaddrmsg = 8 bytes
        let mut body = vec![0u8; 8];
        body[0] = libc::AF_INET as u8;
        body[1] = prefix_len;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        push_nla(&mut body, IFA_LOCAL, &addr.octets());
        push_nla(&mut body, IFA_ADDRESS, &addr.octets());
        let total = (16 + body.len()) as u32;
        let mut pkt = Vec::with_capacity(total as usize);
        pkt.extend_from_slice(&total.to_ne_bytes());
        pkt.extend_from_slice(&RTM_NEWADDR.to_ne_bytes());
        pkt.extend_from_slice(
            &(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE).to_ne_bytes(),
        );
        pkt.extend_from_slice(&target_seq.to_ne_bytes());
        pkt.extend_from_slice(&0u32.to_ne_bytes());
        pkt.extend_from_slice(&body);
        if unsafe { libc::send(fd, pkt.as_ptr() as *const _, pkt.len(), 0) } < 0 {
            return Err(format!(
                "RTM_NEWADDR send failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut resp = [0u8; 4096];
        for _ in 0..8 {
            let n = unsafe { libc::recv(fd, resp.as_mut_ptr() as *mut _, resp.len(), 0) };
            if n < 20 {
                return Err(format!(
                    "RTM_NEWADDR recv failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
            let rseq = u32::from_ne_bytes(resp[8..12].try_into().unwrap());
            if rseq != target_seq {
                continue;
            }
            if rtype == NLMSG_ERROR {
                let errno = i32::from_ne_bytes(resp[16..20].try_into().unwrap());
                return if errno == 0 {
                    Ok(())
                } else {
                    Err(format!("RTM_NEWADDR errno={errno}"))
                };
            }
        }
        Err("RTM_NEWADDR no ACK".to_string())
    }

    /// Probes SRv6 NEXT-C-SID, VRF End.DT4, seg6 encap.red, nexthop v6, resilient nexthop group,
    /// and optional MPLS-iptunnel inside a throwaway `unshare(CLONE_NEWNET)` thread.
    /// Leaves zero entries in `/run/netns` and never touches the host network namespace.
    pub fn probe_kernel_features_in_anon_netns(
        check_mpls: bool,
    ) -> Result<KernelFeatureProbe, String> {
        let handle = std::thread::spawn(move || -> Result<KernelFeatureProbe, String> {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(format!(
                    "unshare(CLONE_NEWNET) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let (fd, strict_chk) = open_nl_in_current_netns()?;
            let mut seq = 0u32;
            let dummy_sr0 = create_link_in_current(fd, &mut seq, "sr0", "dummy", None);
            if let Err(ref e) = dummy_sr0 {
                unsafe {
                    libc::close(fd);
                }
                return Ok(KernelFeatureProbe {
                    dummy_sr0: Err(e.clone()),
                    seg6local_next_csid: Err("skipped: sr0 creation failed".to_string()),
                    vrf_end_dt4: Err("skipped: sr0 creation failed".to_string()),
                    seg6_encap_red: Err("skipped: sr0 creation failed".to_string()),
                    nexthop_v6: Err("skipped: sr0 creation failed".to_string()),
                    resilient_nh_group: Err("skipped: sr0 creation failed".to_string()),
                    mpls_iptunnel: if check_mpls {
                        Some(Err("skipped: sr0 creation failed".to_string()))
                    } else {
                        None
                    },
                });
            }

            // Build a temporary programmer owning `fd` inside this anonymous netns.
            // Open `/proc/thread-self/ns/net` (NOT `/proc/self/ns/net`, which resolves to the main
            // thread's host netns), and `reconnect()` also refuses `<anon>` handles as defense-in-depth.
            let thread_ns_file = std::fs::File::open("/proc/thread-self/ns/net")
                .map_err(|e| format!("open /proc/thread-self/ns/net: {e}"))?;
            let dummy_handle = veer_common::NetnsHandle::from_anon_fd_for_probe(thread_ns_file);
            let mut prog = NetnsRouteProgrammer {
                fd,
                seq,
                proto: 199,
                ns: dummy_handle,
                watched_ifaces: vec!["sr0".to_string(), "vrf-c10".to_string()],
                if_indices: BTreeMap::new(),
                dump_buf: vec![0u8; 65536],
                strict_chk,
                write_mode: WriteMode::apply_unrestricted(),
                blocked_writes: Arc::new(AtomicU64::new(0)),
            };
            let _ = prog.refresh_if_indices();

            let seg6local_next_csid = prog.install_v6_route(&DesiredV6Route {
                table_id: 254,
                dst: "fd7e:7eff:1::".parse().unwrap(),
                prefix_len: 48,
                proto: 199,
                action: RouteActionV6::Unicast,
                oif_name: Some("sr0".to_string()),
                gateway: None,
                mtu: None,
                metric: Some(128),
                nexthop_id: None,
                encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndNextCsid),
            });

            let vrf_end_dt4 = (|| -> Result<(), String> {
                let mut lseq = prog.seq;
                create_link_in_current(prog.fd, &mut lseq, "vrf-c10", "vrf", Some(1010))?;
                prog.seq = lseq;
                let _ = std::fs::write("/proc/sys/net/vrf/strict_mode", "1");
                prog.refresh_if_indices()?;
                prog.install_v6_route(&DesiredV6Route {
                    table_id: 254,
                    dst: "fd7e:7eff:1:d010::".parse().unwrap(),
                    prefix_len: 64,
                    proto: 199,
                    action: RouteActionV6::Unicast,
                    oif_name: Some("vrf-c10".to_string()),
                    gateway: None,
                    mtu: None,
                    metric: Some(128),
                    nexthop_id: None,
                    encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndDt4VrfTable { vrftable: 1010 }),
                })
            })();

            let seg6_encap_red = prog.install_route(&DesiredRoute {
                table_id: 1010,
                dst: Ipv4Addr::new(10, 99, 254, 0),
                prefix_len: 24,
                proto: 199,
                route_mtu: 1400,
                inner_mtu: 1336,
                real_overhead: 40,
                kernel_headroom: 64,
                oif_name: "sr0".to_string(),
                encap: EncapSpec::Seg6 {
                    reduced: true,
                    segs: vec!["fd7e:7eff:2:d010::".parse().unwrap()],
                },
                backend: veer_common::DataplaneKind::Srv6Usid,
            });

            let nexthop_v6 = prog.install_nexthop_v6(&NexthopV6Spec {
                id: 7001,
                proto: 199,
                oif_name: "sr0".to_string(),
                gateway: None,
            });
            let resilient_nh_group = if nexthop_v6.is_ok() {
                prog.install_resilient_nh_group(&ResilientNhGroupSpec {
                    id: 7002,
                    proto: 199,
                    members: vec![(7001, 1)],
                    buckets: 16,
                })
            } else {
                Err("skipped: nexthop_v6 failed".to_string())
            };

            let mpls_iptunnel = if check_mpls {
                Some((|| -> Result<(), String> {
                    if let Err(e) = std::fs::write("/proc/sys/net/mpls/platform_labels", "100000") {
                        return Err(format!("net.mpls.platform_labels unavailable: {e}"));
                    }
                    let sr0_idx = prog.ifindex("sr0")?;
                    let mut aseq = prog.seq;
                    add_v4_addr_in_current(
                        prog.fd,
                        &mut aseq,
                        sr0_idx,
                        Ipv4Addr::new(10, 254, 0, 1),
                        30,
                    )?;
                    prog.seq = aseq;
                    prog.install_route(&DesiredRoute {
                        table_id: 1010,
                        dst: Ipv4Addr::new(10, 99, 253, 0),
                        prefix_len: 24,
                        proto: 199,
                        route_mtu: 1400,
                        inner_mtu: 1360,
                        real_overhead: 40,
                        kernel_headroom: 40,
                        oif_name: "sr0".to_string(),
                        encap: EncapSpec::Mpls {
                            labels: vec![100],
                            gateway: Ipv4Addr::new(10, 254, 0, 2),
                            oif_name: "sr0".to_string(),
                        },
                        backend: veer_common::DataplaneKind::SrMpls,
                    })
                })())
            } else {
                None
            };

            Ok(KernelFeatureProbe {
                dummy_sr0,
                seg6local_next_csid,
                vrf_end_dt4,
                seg6_encap_red,
                nexthop_v6,
                resilient_nh_group,
                mpls_iptunnel,
            })
        });
        handle
            .join()
            .map_err(|_| "kernel feature probe thread panicked".to_string())?
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    pub struct NetnsRouteProgrammer {
        proto: u8,
        write_mode: WriteMode,
        blocked_writes: Arc<AtomicU64>,
    }
    impl NetnsRouteProgrammer {
        fn check_write(&self, msg_type: u16) -> Result<(), String> {
            if self.write_mode.is_blocked() && is_mutating_rtnetlink_msg(msg_type) {
                self.blocked_writes.fetch_add(1, Ordering::Relaxed);
                return Err(format!("WriteBlocked({msg_type})"));
            }
            Ok(())
        }
        pub fn open(
            netns: &str,
            proto: u8,
            sr_dev: &str,
            ifaces: &[String],
        ) -> Result<Self, String> {
            let ns = veer_common::NetnsHandle::open_checked(netns)?;
            Self::open_with_handle(ns, proto, sr_dev, ifaces)
        }
        pub fn open_with_handle(
            _ns: veer_common::NetnsHandle,
            proto: u8,
            _sr_dev: &str,
            _ifaces: &[String],
        ) -> Result<Self, String> {
            Ok(Self {
                proto,
                write_mode: WriteMode::apply_scoped(vec![proto], true),
                blocked_writes: Arc::new(AtomicU64::new(0)),
            })
        }
        pub fn open_inspect_with_handle(
            _ns: veer_common::NetnsHandle,
            proto: u8,
        ) -> Result<Self, String> {
            Ok(Self {
                proto,
                write_mode: WriteMode::Blocked,
                blocked_writes: Arc::new(AtomicU64::new(0)),
            })
        }
        pub fn open_readonly_with_handle(
            _ns: veer_common::NetnsHandle,
            proto: u8,
            _ifaces: &[String],
            blocked_writes: Arc<AtomicU64>,
        ) -> Result<Self, String> {
            Ok(Self {
                proto,
                write_mode: WriteMode::Blocked,
                blocked_writes,
            })
        }
        pub fn set_write_mode(&mut self, mode: WriteMode, blocked_writes: Arc<AtomicU64>) {
            self.write_mode = mode;
            self.blocked_writes = blocked_writes;
        }
        pub fn write_mode(&self) -> &WriteMode {
            &self.write_mode
        }
        pub fn list_all_links(&mut self) -> Result<Vec<(String, u32, u32, bool)>, String> {
            Ok(Vec::new())
        }
        pub fn list_all_links_detailed(&mut self) -> Result<Vec<DetailedLinkInfo>, String> {
            Ok(Vec::new())
        }
        pub fn list_iface_addrs(
            &mut self,
        ) -> Result<BTreeMap<u32, Vec<ObservedIfaceAddr>>, String> {
            Ok(BTreeMap::new())
        }
        pub fn ensure_v6_main_rule(
            &mut self,
            _pref: u32,
            _prefix: Ipv6Addr,
            _len: u8,
        ) -> Result<(), String> {
            self.check_write(32)
        }
        pub fn refresh_if_indices(&mut self) -> Result<(), String> {
            Ok(())
        }
        pub fn ifindex(&self, name: &str) -> Result<u32, String> {
            Err(format!("unknown interface index for '{name}'"))
        }
        pub fn ifname_by_index(&self, _idx: u32) -> Option<String> {
            None
        }
        pub fn ensure_v4_fwmark_rule(
            &mut self,
            _pref: u32,
            _fwmark: u32,
            _table_id: u32,
        ) -> Result<(), String> {
            self.check_write(32)
        }
        pub fn ensure_v6_locator_route(
            &mut self,
            _prefix: Ipv6Addr,
            _len: u8,
            _iface: &str,
        ) -> Result<(), String> {
            self.check_write(24)
        }
        pub fn ensure_v6_blackhole(&mut self, _prefix: Ipv6Addr, _len: u8) -> Result<(), String> {
            self.check_write(24)
        }
        pub fn install_route(&mut self, _route: &DesiredRoute) -> Result<(), String> {
            self.check_write(24)
        }
        pub fn install_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            routes.iter().map(|_| self.check_write(24)).collect()
        }
        pub fn delete_route(&mut self, _key: &RouteKey) -> Result<(), String> {
            self.check_write(25)
        }
        pub fn delete_route_with_scope(
            &mut self,
            _key: &RouteKey,
            _scope: u8,
        ) -> Result<(), String> {
            self.check_write(25)
        }
        pub fn dump_managed_v4_routes(
            &mut self,
        ) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            let _ = self.proto;
            Ok(BTreeMap::new())
        }
        pub fn dump_managed_v4_routes_in_table(
            &mut self,
            _table_id: Option<u32>,
        ) -> Result<BTreeMap<RouteKey, ObservedRoute>, String> {
            let _ = self.proto;
            Ok(BTreeMap::new())
        }
        pub fn verify_route(&mut self, _desired: &DesiredRoute) -> Result<(), String> {
            Ok(())
        }
        pub fn verify_route_in_dump(
            &self,
            _desired: &DesiredRoute,
            _routes: &BTreeMap<RouteKey, ObservedRoute>,
        ) -> Result<(), String> {
            Ok(())
        }
        pub fn delete_v6_route(
            &mut self,
            key: &RouteKeyV6,
            proto: u8,
            scope: u8,
        ) -> Result<(), String> {
            self.delete_v6_route_with_metric(key, proto, scope, None)
        }
        pub fn delete_v6_route_with_metric(
            &mut self,
            _key: &RouteKeyV6,
            proto: u8,
            _scope: u8,
            _metric: Option<u32>,
        ) -> Result<(), String> {
            validate_rollback_protos(&[proto])?;
            self.check_write(25)
        }
        pub fn verify_routes_batch(&mut self, routes: &[DesiredRoute]) -> Vec<Result<(), String>> {
            routes.iter().map(|_| Ok(())).collect()
        }
        pub fn rollback_all(&mut self) -> Result<usize, String> {
            self.rollback_protos(&[self.proto])
        }
        pub fn rollback_protos(&mut self, protos: &[u8]) -> Result<usize, String> {
            validate_rollback_protos(protos)?;
            self.check_write(25)?;
            Ok(0)
        }
        pub fn dump_rules(
            &mut self,
            _family: u8,
            _proto_filter: Option<u8>,
        ) -> Result<Vec<ObservedRule>, String> {
            Ok(Vec::new())
        }
        pub fn delete_rule(&mut self, rule: &ObservedRule) -> Result<(), String> {
            validate_rollback_protos(&[rule.proto])?;
            self.check_write(33)
        }
        pub fn dump_nexthops_for_proto(&mut self, _proto: u8) -> Result<Vec<u32>, String> {
            Ok(Vec::new())
        }
        pub fn dump_nexthops_detailed_for_proto(
            &mut self,
            _proto: u8,
        ) -> Result<BTreeMap<u32, (u32, Option<Ipv6Addr>)>, String> {
            Ok(BTreeMap::new())
        }
        pub fn verify_nexthop_v6(&mut self, _nh: &NexthopV6Spec) -> Result<(), String> {
            Ok(())
        }
        pub fn delete_nexthop(&mut self, _id: u32, proto: u8) -> Result<(), String> {
            validate_rollback_protos(&[proto])?;
            self.check_write(105)
        }
        pub fn ensure_v6_table_rule(
            &mut self,
            _pref: u32,
            _prefix: Ipv6Addr,
            _len: u8,
            _table_id: u32,
            _proto: u8,
        ) -> Result<(), String> {
            self.check_write(32)
        }
        pub fn install_v6_route(&mut self, _route: &DesiredV6Route) -> Result<(), String> {
            self.check_write(24)
        }
        pub fn dump_local_prefixes(&mut self) -> Result<LocalPrefixes, String> {
            Err("netlink requires Linux".to_string())
        }
        pub fn dump_v6_routes(
            &mut self,
            _proto: u8,
            _table_id: Option<u32>,
        ) -> Result<BTreeMap<RouteKeyV6, ObservedV6Route>, String> {
            Ok(BTreeMap::new())
        }
        pub fn verify_v6_route(&mut self, _desired: &DesiredV6Route) -> Result<(), String> {
            Ok(())
        }
        pub fn verify_v6_routes_batch(
            &mut self,
            routes: &[DesiredV6Route],
        ) -> Vec<Result<(), String>> {
            vec![Ok(()); routes.len()]
        }
        pub fn install_nexthop_v6(&mut self, _nh: &NexthopV6Spec) -> Result<(), String> {
            self.check_write(104)
        }
        pub fn install_pic_seg6_nexthop(
            &mut self,
            _id: u32,
            _proto: u8,
            _oif_name: &str,
            _reduced: bool,
            _segs: &[Ipv6Addr],
        ) -> Result<(), String> {
            self.check_write(104)
        }
        pub fn probe_pic_seg6_nexthop_support(
            &mut self,
            _oif_name: &str,
            _proto: u8,
            _test_seg: Ipv6Addr,
        ) -> bool {
            false
        }
        pub fn install_resilient_nh_group(
            &mut self,
            _grp: &ResilientNhGroupSpec,
        ) -> Result<(), String> {
            self.check_write(104)
        }
    }
    pub fn open_link_events_with_handle(_ns: &veer_common::NetnsHandle) -> Result<i32, String> {
        Err("RTMGRP_LINK requires Linux".to_string())
    }
    pub fn open_link_events_in_netns(_netns: &str) -> Result<i32, String> {
        Err("RTMGRP_LINK requires Linux".to_string())
    }
    pub fn parse_link_event_frame(_frame: &[u8]) -> Vec<(String, bool)> {
        Vec::new()
    }
    pub fn probe_kernel_features_in_anon_netns(
        _check_mpls: bool,
    ) -> Result<KernelFeatureProbe, String> {
        Err("kernel feature probe requires Linux".to_string())
    }
}

pub use imp::{
    open_link_events_in_netns, open_link_events_with_handle, parse_link_event_frame,
    probe_kernel_features_in_anon_netns, NetnsRouteProgrammer,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_prefixes_take_in_routes_of_the_asked_type_only() {
        let msg = |family: u8, len: u8, rt_type: u8, dst: Option<&[u8]>| {
            let mut m = vec![family, len, 0, 0, 255, 2, 254, rt_type, 0, 0, 0, 0];
            push_nla(&mut m, 15, &255u32.to_ne_bytes()); // RTA_TABLE comes first
            if let Some(d) = dst {
                push_nla(&mut m, RTA_DST, d);
            }
            m
        };
        let v6: Ipv6Addr = "fd00:1::1".parse().unwrap();
        let mut got = LocalPrefixes::default();
        got.push_route(&msg(AF_INET_NL, 32, 2, Some(&[10, 98, 12, 1])), 2);
        got.push_route(&msg(AF_INET_NL, 8, 2, Some(&[127, 0, 0, 0])), 2);
        got.push_route(&msg(AF_INET_NL, 32, 1, Some(&[10, 0, 0, 9])), 2);
        got.push_route(&msg(AF_INET6_NL, 128, 2, Some(&v6.octets())), 2);
        got.push_route(&msg(AF_INET6_NL, 0, 2, None), 2);
        got.push_route(&[AF_INET_NL, 32, 0], 2);
        assert_eq!(
            got.v4,
            vec![
                (Ipv4Addr::new(10, 98, 12, 1), 32),
                (Ipv4Addr::new(127, 0, 0, 0), 8)
            ]
        );
        assert_eq!(got.v6, vec![(v6, 128), (Ipv6Addr::UNSPECIFIED, 0)]);
    }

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

    /// Builds the kernel's dump of `desired` as `RTM_NEWROUTE` payload, in `fib_dump_info` order:
    /// `RTA_ENCAP` (without `NLA_F_NESTED`) comes before `RTA_ENCAP_TYPE`.
    fn v4_dump_msg(desired: &DesiredRoute, oif: u32) -> Vec<u8> {
        let (encap_type, sub_type, payload) = match &desired.encap {
            EncapSpec::Seg6 { reduced, segs } => (
                LWTUNNEL_ENCAP_SEG6,
                SEG6_IPTUNNEL_SRH,
                encode_seg6_iptunnel_srh(*reduced, segs).unwrap(),
            ),
            EncapSpec::Mpls { labels, .. } => (
                LWTUNNEL_ENCAP_MPLS,
                MPLS_IPTUNNEL_DST,
                encode_mpls_label_stack(labels).unwrap(),
            ),
        };
        // struct rtmsg; rtm_table is RT_TABLE_COMPAT for table ids above 255.
        let mut msg = vec![
            AF_INET_NL,
            desired.prefix_len,
            0,
            0,
            252,
            desired.proto,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
            0,
            0,
            0,
        ];
        push_nla(&mut msg, RTA_TABLE, &desired.table_id.to_ne_bytes());
        push_nla(&mut msg, RTA_DST, &desired.dst.octets());
        let mut metrics = Vec::new();
        push_nla(&mut metrics, RTAX_MTU, &desired.route_mtu.to_ne_bytes());
        push_nla(&mut msg, RTA_METRICS, &metrics);
        if let EncapSpec::Mpls { gateway, .. } = &desired.encap {
            push_nla(&mut msg, RTA_GATEWAY, &gateway.octets());
        }
        push_nla(&mut msg, RTA_OIF, &oif.to_ne_bytes());
        let mut nest = Vec::new();
        push_nla(&mut nest, sub_type, &payload);
        push_nla(&mut msg, RTA_ENCAP, &nest);
        push_nla(&mut msg, RTA_ENCAP_TYPE, &encap_type.to_ne_bytes());
        msg
    }

    /// Parses the dump of `encap` and runs the 2PC read-back check against it.
    fn v4_readback(encap: EncapSpec) -> Result<ObservedRoute, String> {
        let desired = DesiredRoute {
            table_id: 1010,
            dst: Ipv4Addr::new(10, 99, 4, 0),
            prefix_len: 24,
            proto: 199,
            route_mtu: 1420,
            inner_mtu: 1380,
            real_overhead: 40,
            kernel_headroom: 40,
            oif_name: "sr0".to_string(),
            encap,
            backend: veer_common::DataplaneKind::SrMpls,
        };
        let obs = parse_v4_route_msg(&v4_dump_msg(&desired, 7)).expect("rtmsg header");
        let dump = BTreeMap::from([(obs.key.clone(), obs.clone())]);
        check_observed_v4_route(&desired, 7, &dump).map(|()| obs)
    }

    #[test]
    fn v4_dump_reads_back_mpls_stacks_of_every_depth() {
        // 1..=6 is every depth SrMplsBackend can emit; 12 B and up collide with a seg6 SRH.
        let failed: Vec<String> = (1..=6u32)
            .filter_map(|n| {
                let got = v4_readback(EncapSpec::Mpls {
                    labels: (0..n).map(|i| 16_001 + i).collect(),
                    gateway: Ipv4Addr::new(10, 98, 112, 2),
                    oif_name: "sr0".to_string(),
                });
                match got {
                    Ok(obs) if obs.seg6_mode.is_none() && obs.seg6_segs.is_empty() => None,
                    Ok(obs) => Some(format!("{n} labels: seg6 fields set: {obs:?}")),
                    Err(e) => Some(format!("{n} labels: {e}")),
                }
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn v4_dump_reads_back_seg6_encap() {
        let segs: Vec<Ipv6Addr> = ["fd7e:7e0f:2::1", "fd7e:7e0f:3::1", "fd7e:7e0f:4::d010"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        for reduced in [false, true] {
            for n in 1..=segs.len() {
                let obs = v4_readback(EncapSpec::Seg6 {
                    reduced,
                    segs: segs[..n].to_vec(),
                })
                .unwrap_or_else(|e| panic!("reduced={reduced} {n} segs: {e}"));
                assert!(obs.mpls_labels.is_empty());
            }
        }
    }

    #[test]
    fn mpls_delroute_body_is_what_net_mpls_accepts() {
        let label = encode_mpls_label_stack(&[2024]).unwrap();
        let body = encode_mpls_delroute_body(20, 199, &label);
        // struct rtmsg: main table (254), universe scope, RTN_UNICAST, no flags.
        assert_eq!(body[..12], [AF_MPLS, 20, 0, 0, 254, 199, 0, 1, 0, 0, 0, 0]);
        // RTA_TABLE is an unsupported attribute for net/mpls.
        assert_eq!(parse_nlas(&body[12..]), [(RTA_DST, &label[..])]);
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

    #[test]
    fn seg6local_roundtrip_dx2_b6() {
        let dx2 = Seg6LocalSpec::EndDx2 { oif: 42 };
        let enc_dx2 = encode_seg6_local_nlas(&dx2).unwrap();
        assert_eq!(parse_seg6_local_nlas(&enc_dx2), Some(dx2));

        let s1: Ipv6Addr = "fd7e:7e0f:2::1".parse().unwrap();
        let s2: Ipv6Addr = "fd7e:7e0f:4::d010".parse().unwrap();
        let b6 = Seg6LocalSpec::EndB6Encaps { srh: vec![s1, s2] };
        let enc_b6 = encode_seg6_local_nlas(&b6).unwrap();
        assert_eq!(parse_seg6_local_nlas(&enc_b6), Some(b6));

        // Empty SRH in End.B6.Encaps must fail cleanly on encode (never emit malformed NLA).
        assert!(encode_seg6_local_nlas(&Seg6LocalSpec::EndB6Encaps { srh: Vec::new() }).is_err());

        // parse_raw_srh uses first_segment + 1 so trailing SRH TLVs are ignored cleanly.
        let mut srh_with_tlv = encode_raw_srh(&[s1, s2]).unwrap();
        srh_with_tlv[1] += 2; // +16 B trailing TLV
        srh_with_tlv.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_raw_srh(&srh_with_tlv), Some(vec![s1, s2]));

        // uAPI constant values verified against <linux/seg6_local.h> & <linux/seg6_iptunnel.h>.
        assert_eq!(SEG6_LOCAL_ACTION_END_DX2, 4);
        assert_eq!(SEG6_LOCAL_ACTION_END_B6_ENCAP, 10);
        assert_eq!(SEG6_LOCAL_SRH, 2);
        assert_eq!(SEG6_LOCAL_OIF, 7);
        assert_eq!(SEG6_LOCAL_COUNTERS, 10);
        assert_eq!(SEG6_IPTUN_MODE_L2ENCAP, 2);
        assert_eq!(SEG6_IPTUN_MODE_L2ENCAP_RED, 4);
    }

    #[test]
    fn batch_verify_equals_per_route() {
        let d1: Ipv6Addr = "fd7e:7e80:2::".parse().unwrap();
        let d2: Ipv6Addr = "fd7e:7e80:3::".parse().unwrap();
        let d3: Ipv6Addr = "fd7e:7e00:4::".parse().unwrap();
        let r1 = DesiredV6Route {
            table_id: 1601,
            dst: d1,
            prefix_len: 48,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("wg2".to_string()),
            gateway: None,
            mtu: None,
            metric: Some(256),
            nexthop_id: None,
            encap: EncapSpecV6::None,
        };
        let r2 = DesiredV6Route {
            table_id: 1601,
            dst: d2,
            prefix_len: 48,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("wg3".to_string()),
            gateway: None,
            mtu: None,
            metric: Some(256),
            nexthop_id: None,
            encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndDx2 { oif: 7 }),
        };
        let r3 = DesiredV6Route {
            table_id: 254,
            dst: d3,
            prefix_len: 48,
            proto: 199,
            action: RouteActionV6::Unicast,
            oif_name: None,
            gateway: None,
            mtu: None,
            metric: Some(512),
            nexthop_id: Some(7004),
            encap: EncapSpecV6::None,
        };
        let routes = vec![r1.clone(), r2.clone(), r3.clone()];
        let oifs = vec![Ok(Some(12)), Ok(Some(13)), Ok(None)];

        let mut dump_flex = BTreeMap::new();
        let k1 = RouteKeyV6 {
            table_id: 1601,
            dst: d1,
            prefix_len: 48,
        };
        dump_flex.insert(
            k1.clone(),
            ObservedV6Route {
                key: k1,
                proto: 201,
                rtm_type: 1,
                scope: 0,
                oif_index: 12,
                gateway: None,
                mtu: None,
                metric: Some(256),
                nexthop_id: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );
        // Intentionally mismatch r2 seg6_local oif (9 != 7) to test mixed pass/fail parity!
        let k2 = RouteKeyV6 {
            table_id: 1601,
            dst: d2,
            prefix_len: 48,
        };
        dump_flex.insert(
            k2.clone(),
            ObservedV6Route {
                key: k2,
                proto: 201,
                rtm_type: 1,
                scope: 0,
                oif_index: 13,
                gateway: None,
                mtu: None,
                metric: Some(256),
                nexthop_id: None,
                encap_type: Some(LWTUNNEL_ENCAP_SEG6_LOCAL),
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: Some(Seg6LocalSpec::EndDx2 { oif: 9 }),
            },
        );
        let mut dump_main = BTreeMap::new();
        let k3 = RouteKeyV6 {
            table_id: 254,
            dst: d3,
            prefix_len: 48,
        };
        dump_main.insert(
            k3.clone(),
            ObservedV6Route {
                key: k3,
                proto: 199,
                rtm_type: 1,
                scope: 0,
                oif_index: 0,
                gateway: None,
                mtu: None,
                metric: Some(512),
                nexthop_id: Some(7004),
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );

        let mut dumps = BTreeMap::new();
        dumps.insert((201, 1601), Ok(dump_flex.clone()));
        dumps.insert((199, 254), Ok(dump_main.clone()));

        let batch = check_observed_v6_routes_batch(&routes, &oifs, &dumps);
        let per_route = vec![
            check_observed_v6_route(&r1, Some(12), &dump_flex),
            check_observed_v6_route(&r2, Some(13), &dump_flex),
            check_observed_v6_route(&r3, None, &dump_main),
        ];
        assert_eq!(batch, per_route);
        assert!(batch[0].is_ok());
        assert!(batch[1].is_err());
        assert!(batch[2].is_ok());
    }

    #[test]
    fn check_observed_v6_route_rejects_leftover_encap_on_a_plain_route() {
        let dst: Ipv6Addr = "fd7e:7e80:4::".parse().unwrap();
        let gw: Ipv6Addr = "fd7e:7e8f::3".parse().unwrap();
        let key = RouteKeyV6 {
            table_id: 1601,
            dst,
            prefix_len: 48,
        };
        let mut desired = DesiredV6Route {
            table_id: 1601,
            dst,
            prefix_len: 48,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("wg3".to_string()),
            gateway: Some(gw),
            mtu: None,
            metric: Some(256),
            nexthop_id: None,
            encap: EncapSpecV6::None,
        };
        let mut obs = ObservedV6Route {
            key: key.clone(),
            proto: 201,
            rtm_type: RTN_UNICAST,
            scope: 0,
            oif_index: 13,
            gateway: Some(gw),
            mtu: Some(1524),
            metric: Some(256),
            nexthop_id: None,
            encap_type: Some(LWTUNNEL_ENCAP_SEG6),
            seg6_mode: Some(SEG6_IPTUN_MODE_ENCAP_RED),
            seg6_segs: vec!["fd7e:7e80:5:4:d010::".parse().unwrap()],
            seg6_local: None,
        };
        let check = |d: &DesiredV6Route, o: &ObservedV6Route| {
            check_observed_v6_route(d, Some(13), &BTreeMap::from([(key.clone(), o.clone())]))
        };
        // Same oif and gateway, but the kernel route still encapsulates.
        assert!(check(&desired, &obs).is_err());
        obs.encap_type = None;
        assert!(check(&desired, &obs).is_ok());
        // A nexthop object reports its own attributes.
        desired.nexthop_id = Some(7004);
        obs.nexthop_id = Some(7004);
        obs.encap_type = Some(LWTUNNEL_ENCAP_SEG6);
        assert!(check(&desired, &obs).is_ok());
    }

    #[test]
    fn seg6_local_nlas_roundtrip_all_variants() {
        let nh6: Ipv6Addr = "fd7e:7e80:2::1".parse().unwrap();
        let specs = [
            Seg6LocalSpec::EndNextCsid,
            Seg6LocalSpec::EndXNextCsid { nh6 },
            Seg6LocalSpec::EndDt6Table { table: 255 },
            Seg6LocalSpec::EndDt6VrfTable { vrftable: 1010 },
            Seg6LocalSpec::EndDt4VrfTable { vrftable: 1010 },
            Seg6LocalSpec::EndDt46VrfTable { vrftable: 1020 },
        ];
        for spec in specs {
            let encoded = encode_seg6_local_nlas(&spec).unwrap();
            assert_eq!(parse_seg6_local_nlas(&encoded), Some(spec));
        }
        assert!(seg6_local_nlas_roundtrip_check());
        // Verify exact official Linux v6.12 uAPI values (Opus P0-1 cross-check).
        assert_eq!(LWTUNNEL_ENCAP_SEG6_LOCAL, 7);
        assert_eq!(SEG6_LOCAL_TABLE, 3);
        assert_eq!(SEG6_LOCAL_NH6, 5);
        assert_eq!(SEG6_LOCAL_ACTION_END_DT6, 7);
        assert_eq!(SEG6_LOCAL_ACTION_END_DT4, 8);
        assert_eq!(SEG6_LOCAL_FLV_OP_NEXT_CSID, 4);
    }

    fn seg6_local_nlas_roundtrip_check() -> bool {
        let end_raw = encode_seg6_local_nlas(&Seg6LocalSpec::EndNextCsid).unwrap();
        // First NLA: len=8, type=SEG6_LOCAL_ACTION(1), val=END(1)
        u16::from_ne_bytes([end_raw[2], end_raw[3]]) == 1
            && u32::from_ne_bytes(end_raw[4..8].try_into().unwrap()) == 1
            // Nested FLAVORS(11): len=20, type=11|0x8000; OP(1)=1<<4(16)
            && (u16::from_ne_bytes([end_raw[10], end_raw[11]]) & !NLA_F_NESTED) == 11
            && u32::from_ne_bytes(end_raw[16..20].try_into().unwrap()) == (1u32 << 4)
    }

    #[test]
    fn check_observed_v6_route_verifies_unreachable_and_seg6local() {
        let (blk, plen) = crate::format_v6_block_32("fd7e:7e80:").unwrap();
        assert_eq!(blk, "fd7e:7e80::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(plen, 32);

        let key = RouteKeyV6 {
            table_id: 1601,
            dst: blk,
            prefix_len: 32,
        };
        let desired_unreach = DesiredV6Route {
            table_id: 1601,
            dst: blk,
            prefix_len: 32,
            proto: 201,
            action: RouteActionV6::Unreachable,
            oif_name: None,
            gateway: None,
            mtu: None,
            metric: None,
            nexthop_id: None,
            encap: EncapSpecV6::None,
        };
        let mut map = BTreeMap::new();
        map.insert(
            key.clone(),
            ObservedV6Route {
                key: key.clone(),
                proto: 201,
                rtm_type: RTN_UNREACHABLE,
                scope: 0,
                oif_index: 0,
                gateway: None,
                mtu: None,
                metric: None,
                nexthop_id: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );
        assert!(check_observed_v6_route(&desired_unreach, None, &map).is_ok());

        let sid: Ipv6Addr = "fd7e:7e80:1::d010".parse().unwrap();
        let lkey = RouteKeyV6 {
            table_id: 1601,
            dst: sid,
            prefix_len: 128,
        };
        let desired_local = DesiredV6Route {
            table_id: 1601,
            dst: sid,
            prefix_len: 128,
            proto: 201,
            action: RouteActionV6::Unicast,
            oif_name: Some("sr0".to_string()),
            gateway: None,
            mtu: None,
            metric: None,
            nexthop_id: None,
            encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndDt6Table { table: 255 }),
        };
        map.insert(
            lkey.clone(),
            ObservedV6Route {
                key: lkey,
                proto: 201,
                rtm_type: RTN_UNICAST,
                scope: 0,
                oif_index: 9,
                gateway: None,
                mtu: None,
                metric: None,
                nexthop_id: None,
                encap_type: Some(LWTUNNEL_ENCAP_SEG6_LOCAL),
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: Some(Seg6LocalSpec::EndDt6Table { table: 255 }),
            },
        );
        assert!(check_observed_v6_route(&desired_local, Some(9), &map).is_ok());
        assert!(check_observed_v6_route(&desired_local, Some(10), &map).is_err());

        // Guard against rolling back reserved protocols such as RTPROT_STATIC (4).
        assert!(validate_rollback_protos(&[4]).is_err());
        assert!(validate_rollback_protos(&[15]).is_err());
        assert!(validate_rollback_protos(&[199, 201]).is_ok());

        // Exact metric check in 2PC read-back and RTM_DELROUTE RTA_PRIORITY encoding.
        let ov_dst: Ipv6Addr = "fd7e:7e00:2::".parse().unwrap();
        let ov_key = RouteKeyV6 {
            table_id: 254,
            dst: ov_dst,
            prefix_len: 48,
        };
        let desired_ov = DesiredV6Route {
            table_id: 254,
            dst: ov_dst,
            prefix_len: 48,
            proto: 199,
            action: RouteActionV6::Unicast,
            oif_name: None,
            gateway: None,
            mtu: None,
            metric: Some(512),
            nexthop_id: Some(0x00c7_0002),
            encap: EncapSpecV6::None,
        };
        map.insert(
            ov_key.clone(),
            ObservedV6Route {
                key: ov_key.clone(),
                proto: 199,
                rtm_type: RTN_UNICAST,
                scope: 0,
                oif_index: 0,
                gateway: None,
                mtu: None,
                metric: Some(512),
                nexthop_id: Some(0x00c7_0002),
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );
        assert!(check_observed_v6_route(&desired_ov, None, &map).is_ok());
        map.get_mut(&ov_key).unwrap().metric = Some(1024);
        assert!(check_observed_v6_route(&desired_ov, None, &map).is_err());

        let del_body = encode_v6_delroute_body(&ov_key, 199, 0, Some(512));
        assert_eq!(del_body[0], AF_INET6_NL);
        assert_eq!(del_body[1], 48);
        assert_eq!(del_body[5], 199);
        let prio = parse_nlas(&del_body[12..])
            .into_iter()
            .find(|(t, _)| *t == RTA_PRIORITY)
            .map(|(_, v)| u32::from_ne_bytes(v.try_into().unwrap()));
        assert_eq!(prio, Some(512));
        let del_no_metric = encode_v6_delroute_body(&ov_key, 199, 0, None);
        assert!(parse_nlas(&del_no_metric[12..])
            .into_iter()
            .all(|(t, _)| t != RTA_PRIORITY));
    }

    #[test]
    fn check_observed_v4_route_detects_oif_mtu_and_encap_drift() {
        let seg_a: Ipv6Addr = "fd7e:7e00:2:4:d010::".parse().unwrap();
        let seg_b: Ipv6Addr = "fd7e:7e00:3:4:d010::".parse().unwrap();
        let key = RouteKey {
            table_id: 1010,
            dst: Ipv4Addr::new(10, 99, 4, 0),
            prefix_len: 24,
        };
        let desired = DesiredRoute {
            backend: veer_common::DataplaneKind::Srv6Usid,
            table_id: 1010,
            dst: Ipv4Addr::new(10, 99, 4, 0),
            prefix_len: 24,
            proto: 199,
            oif_name: "sr0".to_string(),
            encap: EncapSpec::Seg6 {
                reduced: true,
                segs: vec![seg_a],
            },
            route_mtu: 1444,
            inner_mtu: 1380,
            real_overhead: 40,
            kernel_headroom: 64,
        };
        let mut map = BTreeMap::new();
        assert!(check_observed_v4_route(&desired, 5, &map).is_err());

        let base_obs = ObservedRoute {
            key: key.clone(),
            proto: 199,
            rtm_type: RTN_UNICAST,
            scope: RT_SCOPE_UNIVERSE,
            oif_index: 5,
            gateway: None,
            mtu: Some(1444),
            encap_type: Some(LWTUNNEL_ENCAP_SEG6),
            seg6_mode: Some(SEG6_IPTUN_MODE_ENCAP_RED),
            seg6_segs: vec![seg_a],
            mpls_labels: Vec::new(),
        };
        map.insert(key.clone(), base_obs.clone());
        assert!(check_observed_v4_route(&desired, 5, &map).is_ok());
        // OIF drift caught
        assert!(check_observed_v4_route(&desired, 6, &map).is_err());
        // Seg6 segment drift caught (same key present, different path!)
        let mut drifted_seg = base_obs.clone();
        drifted_seg.seg6_segs = vec![seg_b];
        map.insert(key.clone(), drifted_seg);
        assert!(check_observed_v4_route(&desired, 5, &map).is_err());
        // MTU drift caught
        let mut drifted_mtu = base_obs;
        drifted_mtu.mtu = Some(1380);
        map.insert(key, drifted_mtu);
        assert!(check_observed_v4_route(&desired, 5, &map).is_err());
    }

    #[test]
    fn parse_rule_msg_decodes_v4_fwmark_and_v6_dst_rules() {
        let mut hdr4 = [0u8; 12];
        hdr4[0] = AF_INET_RULE;
        let mut attrs4 = Vec::new();
        push_nla(&mut attrs4, FRA_PRIORITY, &800u32.to_ne_bytes());
        push_nla(&mut attrs4, FRA_FWMARK, &10u32.to_ne_bytes());
        push_nla(&mut attrs4, FRA_TABLE, &1010u32.to_ne_bytes());
        push_nla(&mut attrs4, FRA_PROTOCOL, &[199u8]);
        let r4 = parse_rule_msg(&hdr4, &attrs4).unwrap();
        assert_eq!(r4.family, AF_INET_RULE);
        assert_eq!(r4.priority, Some(800));
        assert_eq!(r4.fwmark, Some(10));
        assert_eq!(r4.table_id, 1010);
        assert_eq!(r4.proto, 199);

        let dst6: Ipv6Addr = "fd7e:7e80::".parse().unwrap();
        let mut hdr6 = [0u8; 12];
        hdr6[0] = AF_INET6_RULE;
        hdr6[1] = 32;
        hdr6[4] = 254;
        let mut attrs6 = Vec::new();
        push_nla(&mut attrs6, FRA_PRIORITY, &110u32.to_ne_bytes());
        push_nla(&mut attrs6, FRA_TABLE, &1601u32.to_ne_bytes());
        push_nla(&mut attrs6, FRA_PROTOCOL, &[201u8]);
        push_nla(&mut attrs6, FRA_DST, &dst6.octets());
        let r6 = parse_rule_msg(&hdr6, &attrs6).unwrap();
        assert_eq!(r6.family, AF_INET6_RULE);
        assert_eq!(r6.dst_len, 32);
        assert_eq!(r6.priority, Some(110));
        assert_eq!(r6.table_id, 1601);
        assert_eq!(r6.proto, 201);
        assert_eq!(r6.dst_v6, Some(dst6));
    }

    #[test]
    fn write_firewall_classifies_all_mutating_rtnetlink_msgs_and_enforces_scope() {
        for m in [16u16, 17, 20, 21, 24, 25, 28, 29, 32, 33, 104, 105] {
            assert!(is_mutating_rtnetlink_msg(m), "expected mutating for {m}");
        }
        for r in [18u16, 22, 26, 30, 34, 106] {
            assert!(!is_mutating_rtnetlink_msg(r), "expected read-only for {r}");
        }

        // Default WriteMode is fail-closed Blocked.
        assert_eq!(WriteMode::default(), WriteMode::Blocked);

        let scoped = WriteMode::apply_scoped(vec![199, 201], true);
        // Owned proto 199 IPv4 route -> allowed
        let mut r199 = [0u8; 12];
        r199[0] = AF_INET_NL;
        r199[5] = 199;
        assert!(check_rtnetlink_write_allowed(&scoped, 24, &r199).is_ok());

        // Foreign proto 186 (BGP) route -> blocked even in Apply(WriteScope)!
        let mut r186 = [0u8; 12];
        r186[0] = AF_INET_NL;
        r186[5] = 186;
        assert!(check_rtnetlink_write_allowed(&scoped, 24, &r186).is_err());

        // Static proto 4 IPv6 /48 main locator -> allowed only when allow_static_v6_locators=true
        let mut loc6 = [0u8; 12];
        loc6[0] = AF_INET6_NL;
        loc6[1] = 48;
        loc6[4] = 254;
        loc6[5] = 4;
        assert!(check_rtnetlink_write_allowed(&scoped, 24, &loc6).is_ok());
        let scoped_no_loc = WriteMode::apply_scoped(vec![199], false);
        assert!(check_rtnetlink_write_allowed(&scoped_no_loc, 24, &loc6).is_err());

        // Foreign rule (proto 42) -> blocked; owned rule (proto 201) -> allowed
        let mut ru42 = vec![0u8; 12];
        push_nla(&mut ru42, 21, &[42u8]);
        assert!(check_rtnetlink_write_allowed(&scoped, 32, &ru42).is_err());
        let mut ru201 = vec![0u8; 12];
        push_nla(&mut ru201, 21, &[201u8]);
        assert!(check_rtnetlink_write_allowed(&scoped, 32, &ru201).is_ok());

        // Link/addr/neigh mutations blocked under scoped Apply
        assert!(check_rtnetlink_write_allowed(&scoped, 16, &[0u8; 16]).is_err());
        assert!(check_rtnetlink_write_allowed(&scoped, 20, &[0u8; 16]).is_err());
    }

    #[cfg(feature = "fault-inject")]
    #[test]
    fn fault_inject_spec_parses_and_triggers_deterministically() {
        let spec = fault_inject::NetlinkFaultSpec::parse(
            "fail:RTM_NEWROUTE_V4:nth=2:count=2:errno=ENOBUFS",
        )
        .unwrap();
        assert_eq!(spec.msg_type, Some(RTM_NEWROUTE));
        assert_eq!(spec.family, Some(AF_INET_NL));
        assert_eq!(spec.nth, 2);
        assert_eq!(spec.count, 2);
        assert_eq!(spec.errno, -105);

        let inj = fault_inject::NetlinkFaultInjector::new(spec);
        // Non-matching family (v6) must not advance counter or fail
        assert_eq!(inj.check(RTM_NEWROUTE, Some(AF_INET6_NL)), None);
        // Non-matching msg_type must not advance counter or fail
        assert_eq!(inj.check(RTM_DELROUTE, Some(AF_INET_NL)), None);
        // Matching v4 RTM_NEWROUTE: 1st passes, 2nd & 3rd fail with ENOBUFS, 4th passes (self-heal)
        assert_eq!(inj.check(RTM_NEWROUTE, Some(AF_INET_NL)), None);
        assert_eq!(inj.check(RTM_NEWROUTE, Some(AF_INET_NL)), Some(-105));
        assert_eq!(inj.check(RTM_NEWROUTE, Some(AF_INET_NL)), Some(-105));
        assert_eq!(inj.check(RTM_NEWROUTE, Some(AF_INET_NL)), None);

        assert!(fault_inject::NetlinkFaultSpec::parse("bogus").is_none());
        assert!(
            fault_inject::NetlinkFaultSpec::parse("fail:RTM_NEWROUTE:nth=0:errno=ENOBUFS")
                .is_none()
        );
    }
}
