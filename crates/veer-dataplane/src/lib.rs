pub mod backends;
pub mod netlink;
pub mod wg_netlink;

pub use backends::{
    compile_flex_policy_route, create_backend, effective_max_hops, encode_tilfa_repair_carrier,
    encode_tilfa_repair_carrier_with_ua, encode_usid_carrier, encode_usid_carriers, flex_adj_func,
    flex_func_48, flex_node_locator_48, flex_sid_64, encode_usid_node_source, usid_container_count, BackendContext,
    RepairHop, SrMplsBackend, Srv6FullBackend, Srv6UsidBackend,
};
pub use netlink::{
    check_observed_v4_route, check_observed_v6_route, check_observed_v6_routes_batch,
    check_rtnetlink_write_allowed, encode_seg6_local_nlas, is_mutating_rtnetlink_msg,
    parse_seg6_local_nlas, probe_kernel_features_in_anon_netns, DetailedLinkInfo,
    KernelFeatureProbe, NetnsRouteProgrammer, ObservedIfaceAddr, ObservedRoute, ObservedRule,
    RouteKey, WriteMode, WriteScope, AF_INET6_NL, AF_INET_NL,
};
pub use wg_netlink::{
    encode_sockaddr, encode_wg_set_endpoint_body, encode_wg_set_psk_body,
    match_peer_psk_in_device_attrs, merge_wg_device_attrs, parse_sockaddr, zeroize_bytes,
    PskSecret, WgDeviceInfo, WgNetlinkClient, WgPeerInfo,
};

use std::net::{Ipv4Addr, Ipv6Addr};
use veer_common::{AbstractPath, DataplaneKind};

/// Normalizes a 32-bit ULA prefix string (e.g., `"fd7e:7e80"`) into `(Ipv6Addr, 32)`.
pub fn format_v6_block_32(ula_prefix: &str) -> Result<(Ipv6Addr, u8), String> {
    let norm = ula_prefix.trim().trim_end_matches(':');
    let addr: Ipv6Addr = format!("{norm}::")
        .parse()
        .map_err(|e| format!("invalid IPv6 ULA prefix '{ula_prefix}': {e}"))?;
    Ok((addr, 32))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteKeyV6 {
    pub table_id: u32,
    pub dst: Ipv6Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteActionV6 {
    Unicast,
    Unreachable,
    Blackhole,
}

/// Linux `SEG6_LOCAL_*` behaviors used by Flex-Algo, asymmetric TI-LFA, and future L2/BSID
/// extensions (Linux 6.12+/7.0). `EndDx2` and `EndB6Encaps` are encoded/parsed in v0.6.0 (`F2`)
/// for codec & uAPI readiness and are NOT installed by `veerd` in v0.6.0 (`EndB6Encaps` is
/// strictly L3-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg6LocalSpec {
    EndNextCsid,
    EndXNextCsid { nh6: Ipv6Addr },
    EndDx2 { oif: u32 },
    EndB6Encaps { srh: Vec<Ipv6Addr> },
    EndDt6Table { table: u32 },
    EndDt6VrfTable { vrftable: u32 },
    EndDt4VrfTable { vrftable: u32 },
    EndDt46VrfTable { vrftable: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncapSpecV6 {
    None,
    Seg6 {
        reduced: bool,
        segs: Vec<Ipv6Addr>,
    },
    Seg6Local(Seg6LocalSpec),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredV6Route {
    pub table_id: u32,
    pub dst: Ipv6Addr,
    pub prefix_len: u8,
    pub proto: u8,
    pub action: RouteActionV6,
    pub oif_name: Option<String>,
    pub gateway: Option<Ipv6Addr>,
    pub mtu: Option<u32>,
    pub metric: Option<u32>,
    pub nexthop_id: Option<u32>,
    pub encap: EncapSpecV6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedV6Route {
    pub key: RouteKeyV6,
    pub proto: u8,
    pub rtm_type: u8,
    pub scope: u8,
    pub oif_index: u32,
    pub gateway: Option<Ipv6Addr>,
    pub mtu: Option<u32>,
    pub metric: Option<u32>,
    pub nexthop_id: Option<u32>,
    pub encap_type: Option<u16>,
    pub seg6_mode: Option<u32>,
    pub seg6_segs: Vec<Ipv6Addr>,
    pub seg6_local: Option<Seg6LocalSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NexthopV6Spec {
    pub id: u32,
    pub proto: u8,
    pub oif_name: String,
    pub gateway: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResilientNhGroupSpec {
    pub id: u32,
    pub proto: u8,
    pub members: Vec<(u32, u8)>,
    pub buckets: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncapSpec {
    Seg6 {
        /// True = `encap.red` (mode 3), False = `encap` (mode 1).
        reduced: bool,
        /// Segment list in FORWARD traversal order (`[first_hop, ..., final_service_sid]`).
        /// The netlink encoder reverses it into RFC 8754 wire order.
        segs: Vec<Ipv6Addr>,
    },
    Mpls {
        /// MPLS label stack from top (outermost) to bottom (innermost).
        labels: Vec<u32>,
        gateway: Ipv4Addr,
        oif_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredRoute {
    pub table_id: u32,
    pub dst: Ipv4Addr,
    pub prefix_len: u8,
    pub proto: u8,
    /// Compensated RTAX_MTU per Mythos Stage 0 C1 formula.
    pub route_mtu: u32,
    /// Actual usable inner payload MTU (for observability).
    pub inner_mtu: u16,
    /// Real on-wire encap overhead in bytes.
    pub real_overhead: u16,
    /// Linux kernel lwtunnel_headroom deducted from route_mtu.
    pub kernel_headroom: u16,
    pub oif_name: String,
    pub encap: EncapSpec,
    pub backend: DataplaneKind,
}

/// Pluggable Linux kernel data-plane backend abstraction.
/// Keeps CSPF and anti-flapping 100% backend-agnostic while exposing exact
/// Mythos Stage 0 C1 MTU compensation parameters.
pub trait DataplaneBackend: Send + Sync {
    fn kind(&self) -> DataplaneKind;
    fn max_hops(&self) -> usize;
    fn real_overhead(&self, hops: usize) -> u16;
    fn kernel_headroom(&self, hops: usize) -> u16;

    fn compile(
        &self,
        ctx: &BackendContext,
        table_id: u32,
        dst: Ipv4Addr,
        prefix_len: u8,
        path: &AbstractPath,
    ) -> Result<DesiredRoute, String>;

    fn human_summary(&self, route: &DesiredRoute) -> String;
}
