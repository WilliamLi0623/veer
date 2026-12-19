pub mod backends;
pub mod netlink;

pub use backends::{create_backend, BackendContext, SrMplsBackend, Srv6FullBackend, Srv6UsidBackend};
pub use netlink::{NetnsRouteProgrammer, RouteKey};

use std::net::{Ipv4Addr, Ipv6Addr};
use te_common::{AbstractPath, DataplaneKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncapSpec {
    Seg6 {
        /// True = `encap.red` (mode 4), False = `encap` (mode 1).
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

/// Pluggable Linux kernel data-plane backend abstraction (ADR-001 Decision 1).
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
