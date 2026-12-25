use crate::{DataplaneBackend, DesiredRoute, EncapSpec};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use veer_common::{AbstractPath, DataplaneKind, EdgeKey, NodeId};

#[derive(Debug, Clone)]
pub struct BackendContext {
    pub route_proto: u8,
    pub sr_dev: String,
    pub usid_prefix: String,
    pub full_prefix: String,
    pub service_func: u16,
    /// Explicit MPLS carrier neighbor config: first-hop peer NodeId -> (iface, gw, carrier_mtu).
    /// Decouples `sr-mpls` from WireGuard probe interfaces (fixes Mythos Stage 2 M5).
    pub mpls_neighbors: BTreeMap<NodeId, (String, Ipv4Addr, u16)>,
    pub mpls_adj_labels: BTreeMap<EdgeKey, u32>,
    pub mpls_node_labels: BTreeMap<NodeId, u32>,
    /// Maximum NEXT-C-SID containers permitted on `srv6-usid` (`1` by default; `2` when A6
    /// Stage 0 kernel check + `usid_max_containers = 2` + path `CAP16_MULTI_CONTAINER` hold).
    pub max_usid_containers: u8,
}

/// Returns effective max node hops for `kind`: `11` on `srv6-usid` when `allow_two_containers`
/// is true (2 containers, `A6`), otherwise `create_backend(kind).max_hops()` (`5`).
#[inline]
pub fn effective_max_hops(kind: DataplaneKind, allow_two_containers: bool) -> usize {
    if kind == DataplaneKind::Srv6Usid && allow_two_containers {
        11
    } else {
        create_backend(kind).max_hops()
    }
}

fn parse_prefix_bytes(prefix: &str) -> Result<[u8; 4], String> {
    let mut parts = prefix.split(':');
    let h0 = u16::from_str_radix(parts.next().ok_or("bad prefix")?, 16)
        .map_err(|e| format!("bad prefix hextet 0 '{prefix}': {e}"))?;
    let h1 = u16::from_str_radix(parts.next().ok_or("bad prefix")?, 16)
        .map_err(|e| format!("bad prefix hextet 1 '{prefix}': {e}"))?;
    let mut out = [0u8; 4];
    out[0..2].copy_from_slice(&h0.to_be_bytes());
    out[2..4].copy_from_slice(&h1.to_be_bytes());
    Ok(out)
}

/// Returns the number of 128-bit NEXT-C-SID containers required for `hops` node hops plus
/// 1 trailing 16-bit function slot (`ceil((hops + 1) / 6)` -> 1..=5 => 1, 6..=11 => 2, 12..=17 => 3).
#[inline]
pub const fn usid_container_count(hops: usize) -> usize {
    let h = if hops == 0 { 1 } else { hops };
    (h + 1).div_ceil(6)
}

/// Packs 1..=17 node hops plus a trailing 16-bit function slot across 1..=3 NEXT-C-SID
/// carriers (`lblen=32, nflen=16`, up to 6 16-bit slots per 128-bit container).
/// Never splits the final `(egress_node, func)` pair across two containers so egress
/// `End.DT4` / `End.DX2` `/64` lookup (`<prefix>:<egress>:<func>::/64`) always matches
/// in the final container (verified by Joint Stage 0 S0-6 on Linux 6.12 LTS and 7.0).
pub fn encode_usid_carriers(
    prefix: &str,
    transit_and_egress: &[NodeId],
    func: u16,
) -> Result<Vec<Ipv6Addr>, String> {
    if transit_and_egress.is_empty() || transit_and_egress.len() > 17 {
        return Err(format!(
            "srv6-usid multi-container supports 1..=17 node hops (got {})",
            transit_and_egress.len()
        ));
    }
    if func < veer_common::sid_space::L3_DECAP_MIN {
        return Err(format!("uSID function 0x{func:04x} must be >= 0xD000"));
    }
    let pfx = parse_prefix_bytes(prefix)?;
    let n_hops = transit_and_egress.len();
    let n_containers = usid_container_count(n_hops);
    if n_containers == 1 {
        return Ok(vec![encode_usid_carrier(prefix, transit_and_egress, func)?]);
    }
    // Keep `(egress, func)` together in the last container: transit hops fill earlier
    // containers with at most 6 slots each, reserving at least 2 slots in the last container.
    let transit = &transit_and_egress[..n_hops - 1];
    let egress = transit_and_egress[n_hops - 1];
    let mut containers: Vec<Ipv6Addr> = Vec::with_capacity(n_containers);
    let mut cursor = 0usize;
    for c_idx in 0..n_containers {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&pfx);
        let mut slot = 2usize;
        let is_last = c_idx + 1 == n_containers;
        let cap_for_transit = if is_last {
            4 // leave room for egress + func (max 4 transit + egress + func = 6 slots)
        } else {
            // Fill up to 6 transit hops; for all n_hops in 6..=17, taking min(6, remaining)
            // leaves at most 4 transit hops for the last container alongside `(egress, func)`:
            // n=6 -> 5 + [eg,fn]; n=7..11 -> 6 + [0..4, eg, fn]; n=12 -> 6 + 5 + [eg,fn];
            // n=13..17 -> 6 + 6 + [0..4, eg, fn].
            6
        };
        let take = (transit.len() - cursor).min(cap_for_transit);
        for &node in &transit[cursor..cursor + take] {
            let off = slot * 2;
            b[off..off + 2].copy_from_slice(&node.get().to_be_bytes());
            slot += 1;
        }
        cursor += take;
        if is_last {
            let eoff = slot * 2;
            b[eoff..eoff + 2].copy_from_slice(&egress.get().to_be_bytes());
            slot += 1;
            let foff = slot * 2;
            b[foff..foff + 2].copy_from_slice(&func.to_be_bytes());
        }
        containers.push(Ipv6Addr::from(b));
    }
    debug_assert_eq!(cursor, transit.len());
    Ok(containers)
}

/// Packs a NEXT-C-SID uSID carrier (`lblen=32, nflen=16`, up to 5 node hops + 1 function slot).
pub fn encode_usid_carrier(
    prefix: &str,
    transit_and_egress: &[NodeId],
    func: u16,
) -> Result<Ipv6Addr, String> {
    if transit_and_egress.is_empty() || transit_and_egress.len() > 5 {
        return Err(format!(
            "srv6-usid supports 1..=5 node hops (got {}), 6th slot reserved for function",
            transit_and_egress.len()
        ));
    }
    if func < 0xD000 {
        return Err(format!("uSID function 0x{func:04x} must be >= 0xD000"));
    }
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&parse_prefix_bytes(prefix)?);
    let mut slot = 2usize;
    for &node in transit_and_egress {
        let off = slot * 2;
        b[off..off + 2].copy_from_slice(&node.get().to_be_bytes());
        slot += 1;
    }
    let foff = slot * 2;
    b[foff..foff + 2].copy_from_slice(&func.to_be_bytes());
    Ok(Ipv6Addr::from(b))
}

fn format_full_sid(prefix: &str, node: NodeId, func: Option<u16>) -> Result<Ipv6Addr, String> {
    let s = match func {
        None => format!("{prefix}:{:x}::1", node.get()),
        Some(f) => format!("{prefix}:{:x}::{f:x}", node.get()),
    };
    s.parse::<Ipv6Addr>()
        .map_err(|e| format!("invalid full SID '{s}': {e}"))
}

fn compensated_route_mtu(
    min_underlay_mtu: u16,
    real_overhead: u16,
    kernel_headroom: u16,
) -> (u32, u16) {
    let base = min_underlay_mtu.max(1280);
    let inner = base.saturating_sub(real_overhead);
    let route_mtu = (inner as u32) + (kernel_headroom as u32);
    (route_mtu, inner)
}

pub struct Srv6UsidBackend;

impl DataplaneBackend for Srv6UsidBackend {
    fn kind(&self) -> DataplaneKind {
        DataplaneKind::Srv6Usid
    }
    fn max_hops(&self) -> usize {
        5 // Stays 5 until PR 12 A6 negotiates LSA_CAP_MULTI_CONTAINER and usid_max_containers = 2.
    }
    fn real_overhead(&self, hops: usize) -> u16 {
        // Joint Stage 0 S0-9 verified on Linux 6.12 LTS and 7.0:
        // c=1 -> 40 B (no SRH), c=2 -> 64 B (40 + 8 + 16), c=3 -> 80 B (40 + 8 + 32).
        let c = usid_container_count(hops) as u16;
        if c <= 1 {
            40
        } else {
            40 + 8 + 16 * (c - 1)
        }
    }
    fn kernel_headroom(&self, hops: usize) -> u16 {
        // Joint Stage 0 S0-9 verified on Linux 6.12 LTS and 7.0 (`seg6_lwt_headroom`):
        // 40 + 8 + 16*c -> c=1: 64 B, c=2: 80 B, c=3: 96 B.
        let c = usid_container_count(hops) as u16;
        40 + 8 + 16 * c
    }
    fn compile(
        &self,
        ctx: &BackendContext,
        table_id: u32,
        dst: Ipv4Addr,
        prefix_len: u8,
        path: &AbstractPath,
    ) -> Result<DesiredRoute, String> {
        if path.hops.len() < 2 {
            return Err("path must contain at least [headend, endpoint]".to_string());
        }
        let n_hops = path.hops.len() - 1;
        let segs = if n_hops <= 5 {
            vec![encode_usid_carrier(
                &ctx.usid_prefix,
                &path.hops[1..],
                ctx.service_func,
            )?]
        } else if ctx.max_usid_containers >= 2 && n_hops <= 11 {
            encode_usid_carriers(&ctx.usid_prefix, &path.hops[1..], ctx.service_func)?
        } else {
            return Err(format!(
                "srv6-usid supports 1..={} hops with max_usid_containers={} (got {})",
                if ctx.max_usid_containers >= 2 { 11 } else { 5 },
                ctx.max_usid_containers.max(1),
                n_hops
            ));
        };
        let real = self.real_overhead(n_hops);
        let headroom = self.kernel_headroom(n_hops);
        let (route_mtu, inner_mtu) = compensated_route_mtu(path.min_verified_mtu, real, headroom);
        Ok(DesiredRoute {
            table_id,
            dst,
            prefix_len,
            proto: ctx.route_proto,
            route_mtu,
            inner_mtu,
            real_overhead: real,
            kernel_headroom: headroom,
            oif_name: ctx.sr_dev.clone(),
            encap: EncapSpec::Seg6 {
                reduced: true,
                segs,
            },
            backend: self.kind(),
        })
    }
    fn human_summary(&self, route: &DesiredRoute) -> String {
        match &route.encap {
            EncapSpec::Seg6 { segs, .. } if segs.len() == 1 => {
                format!(
                    "srv6-usid encap.red [{}] mtu={} (inner={})",
                    segs[0], route.route_mtu, route.inner_mtu
                )
            }
            EncapSpec::Seg6 { segs, .. } => {
                let s: Vec<String> = segs.iter().map(ToString::to_string).collect();
                format!(
                    "srv6-usid encap.red [{}] mtu={} (inner={})",
                    s.join(", "),
                    route.route_mtu,
                    route.inner_mtu
                )
            }
            _ => "invalid".to_string(),
        }
    }
}

pub struct Srv6FullBackend {
    pub reduced: bool,
}

impl DataplaneBackend for Srv6FullBackend {
    fn kind(&self) -> DataplaneKind {
        DataplaneKind::Srv6Full
    }
    fn max_hops(&self) -> usize {
        5
    }
    fn real_overhead(&self, sid_count: usize) -> u16 {
        let s = sid_count.max(1) as u16;
        if self.reduced {
            if s == 1 {
                40
            } else {
                40 + 8 + 16 * (s - 1)
            }
        } else {
            40 + 8 + 16 * s
        }
    }
    fn kernel_headroom(&self, sid_count: usize) -> u16 {
        let s = sid_count.max(1) as u16;
        40 + 8 + 16 * s
    }
    fn compile(
        &self,
        ctx: &BackendContext,
        table_id: u32,
        dst: Ipv4Addr,
        prefix_len: u8,
        path: &AbstractPath,
    ) -> Result<DesiredRoute, String> {
        if path.hops.len() < 2 {
            return Err("path must contain at least [headend, endpoint]".to_string());
        }
        let mut segs = Vec::with_capacity(path.hops.len() - 1);
        let tail = &path.hops[1..];
        for (i, &n) in tail.iter().enumerate() {
            let is_last = i + 1 == tail.len();
            let sid = if is_last {
                format_full_sid(&ctx.full_prefix, n, Some(ctx.service_func))?
            } else {
                format_full_sid(&ctx.full_prefix, n, None)?
            };
            segs.push(sid);
        }
        let real = self.real_overhead(segs.len());
        let headroom = self.kernel_headroom(segs.len());
        let (route_mtu, inner_mtu) = compensated_route_mtu(path.min_verified_mtu, real, headroom);
        Ok(DesiredRoute {
            table_id,
            dst,
            prefix_len,
            proto: ctx.route_proto,
            route_mtu,
            inner_mtu,
            real_overhead: real,
            kernel_headroom: headroom,
            oif_name: ctx.sr_dev.clone(),
            encap: EncapSpec::Seg6 {
                reduced: self.reduced,
                segs,
            },
            backend: self.kind(),
        })
    }
    fn human_summary(&self, route: &DesiredRoute) -> String {
        match &route.encap {
            EncapSpec::Seg6 { reduced, segs } => {
                let mode = if *reduced { "encap.red" } else { "encap" };
                let list = segs
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "srv6-full {mode} [{list}] mtu={} (inner={})",
                    route.route_mtu, route.inner_mtu
                )
            }
            _ => "invalid".to_string(),
        }
    }
}

pub struct SrMplsBackend;

impl DataplaneBackend for SrMplsBackend {
    fn kind(&self) -> DataplaneKind {
        DataplaneKind::SrMpls
    }
    fn max_hops(&self) -> usize {
        6
    }
    fn real_overhead(&self, labels: usize) -> u16 {
        (labels as u16).saturating_mul(4)
    }
    fn kernel_headroom(&self, labels: usize) -> u16 {
        // Verified empirically in Stage 2.1 (confirming Mythos M5): mpls_iptunnel deducts
        // 4 * labels from explicit route RTAX_MTU, so route_mtu must be compensated back up
        // to carrier_mtu (`inner + real_overhead`).
        self.real_overhead(labels)
    }
    fn compile(
        &self,
        ctx: &BackendContext,
        table_id: u32,
        dst: Ipv4Addr,
        prefix_len: u8,
        path: &AbstractPath,
    ) -> Result<DesiredRoute, String> {
        if path.hops.len() < 2 {
            return Err("path must contain at least [headend, endpoint]".to_string());
        }
        let first_hop = path.hops[1];
        let (iface, gw, carrier_mtu) = ctx
            .mpls_neighbors
            .get(&first_hop)
            .ok_or_else(|| format!("missing explicit mpls_neighbors config for peer {first_hop}"))?
            .clone();

        let mut labels = Vec::new();
        for w in path.hops[1..].windows(2) {
            let ek = EdgeKey::new(w[0], w[1]);
            let adj_lbl = ctx
                .mpls_adj_labels
                .get(&ek)
                .copied()
                .ok_or_else(|| format!("missing explicit mpls_adj_labels entry for {ek}"))?;
            labels.push(adj_lbl);
        }
        let egress = *path.hops.last().unwrap();
        let svc_lbl =
            ctx.mpls_node_labels.get(&egress).copied().ok_or_else(|| {
                format!("missing explicit mpls_node_labels entry for node {egress}")
            })?;
        labels.push(svc_lbl);

        let real = self.real_overhead(labels.len());
        let headroom = self.kernel_headroom(labels.len());
        let eff_base = carrier_mtu.min(path.min_verified_mtu.max(1280));
        let (route_mtu, inner) = compensated_route_mtu(eff_base, real, headroom);
        Ok(DesiredRoute {
            table_id,
            dst,
            prefix_len,
            proto: ctx.route_proto,
            route_mtu,
            inner_mtu: inner,
            real_overhead: real,
            kernel_headroom: headroom,
            oif_name: iface.clone(),
            encap: EncapSpec::Mpls {
                labels,
                gateway: gw,
                oif_name: iface,
            },
            backend: self.kind(),
        })
    }
    fn human_summary(&self, route: &DesiredRoute) -> String {
        match &route.encap {
            EncapSpec::Mpls {
                labels,
                gateway,
                oif_name,
            } => {
                let s = labels
                    .iter()
                    .map(|l| l.to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                format!(
                    "sr-mpls [{s}] via {gateway} dev {oif_name} mtu={}",
                    route.route_mtu
                )
            }
            _ => "invalid".to_string(),
        }
    }
}

pub fn create_backend(kind: DataplaneKind) -> Box<dyn DataplaneBackend> {
    match kind {
        DataplaneKind::Srv6Usid => Box::new(Srv6UsidBackend),
        DataplaneKind::Srv6Full => Box::new(Srv6FullBackend { reduced: false }),
        DataplaneKind::SrMpls => Box::new(SrMplsBackend),
    }
}

/// Lightweight backend-agnostic repair hop representation (avoids coupling `te-dataplane` to `te-cspf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairHop {
    Node(NodeId),
    Adj(NodeId, NodeId),
}

/// Returns `<ula_prefix>:<node:x>::/48` for Flex-Algo node locators inside `fa.table_id`.
pub fn flex_node_locator_48(ula_prefix: &str, node: NodeId) -> Result<(Ipv6Addr, u8), String> {
    let norm = ula_prefix.trim().trim_end_matches(':');
    let addr: Ipv6Addr = format!("{norm}:{:x}::", node.get())
        .parse()
        .map_err(|e| format!("invalid flex locator for '{ula_prefix}' node {node}: {e}"))?;
    Ok((addr, 48))
}

/// Maps peer `NodeId` to its adjacency SID function slot in `0xE000..=0xEFFF`.
pub fn flex_adj_func(peer: NodeId) -> u16 {
    0xE000 | (peer.get() & 0x0FFF)
}

/// Returns `<ula_prefix>:<func:x>::/48` for locally unique 16-bit NEXT-C-SID `uA` (`End.X`) installation.
pub fn flex_func_48(ula_prefix: &str, func: u16) -> Result<(Ipv6Addr, u8), String> {
    if func < 0xD000 {
        return Err(format!("flex uA function 0x{func:04x} must be >= 0xD000"));
    }
    let norm = ula_prefix.trim().trim_end_matches(':');
    let addr: Ipv6Addr = format!("{norm}:{func:x}::")
        .parse()
        .map_err(|e| format!("invalid flex uA '{ula_prefix}:{func:x}::': {e}"))?;
    Ok((addr, 48))
}

/// Returns `<ula_prefix>:<node:x>:<func:x>::/64` (enforcing reserved function range `>= 0xD000`
/// and forbidding `uA` range `0xE000..=0xEFFF`, which must only be installed at `/48` under Flex prefixes).
pub fn flex_sid_64(ula_prefix: &str, node: NodeId, func: u16) -> Result<(Ipv6Addr, u8), String> {
    if func < veer_common::sid_space::L3_DECAP_MIN {
        return Err(format!("flex SID function 0x{func:04x} must be >= 0xD000"));
    }
    if veer_common::sid_space::is_ua_range(func) {
        return Err(format!(
            "flex SID function 0x{func:04x} falls in uA range 0xE000..=0xEFFF (forbidden at /64)"
        ));
    }
    let norm = ula_prefix.trim().trim_end_matches(':');
    let addr: Ipv6Addr = format!("{norm}:{:x}:{func:x}::", node.get())
        .parse()
        .map_err(|e| {
            format!(
                "invalid flex SID '{ula_prefix}:{:x}:{func:x}::': {e}",
                node.get()
            )
        })?;
    Ok((addr, 64))
}

/// Compiles an IPv4 policy route steering traffic into a Flex-Algo (`encap.red` single-SID carrier).
#[allow(clippy::too_many_arguments)]
pub fn compile_flex_policy_route(
    ctx: &BackendContext,
    ula_prefix: &str,
    table_id: u32,
    dst: Ipv4Addr,
    prefix_len: u8,
    endpoint: NodeId,
    service_func: u16,
    min_underlay_mtu: u16,
) -> Result<DesiredRoute, String> {
    let (carrier, _) = flex_sid_64(ula_prefix, endpoint, service_func)?;
    let real = 40u16;
    let headroom = 64u16;
    let (route_mtu, inner_mtu) = compensated_route_mtu(min_underlay_mtu, real, headroom);
    Ok(DesiredRoute {
        table_id,
        dst,
        prefix_len,
        proto: ctx.route_proto,
        route_mtu,
        inner_mtu,
        real_overhead: real,
        kernel_headroom: headroom,
        oif_name: ctx.sr_dev.clone(),
        encap: EncapSpec::Seg6 {
            reduced: true,
            segs: vec![carrier],
        },
        backend: DataplaneKind::Srv6Usid,
    })
}

/// Packs a TI-LFA repair segment list plus final destination locator (and optional tail function)
/// into a single 128-bit NEXT-C-SID carrier (6 remaining 16-bit slots after the 32-bit block).
/// Returns `Err` if slots exceed 6 (never truncates!).
pub fn encode_tilfa_repair_carrier(
    ula_prefix: &str,
    hops: &[RepairHop],
    dst: NodeId,
    tail_func: Option<u16>,
) -> Result<Ipv6Addr, String> {
    encode_tilfa_repair_carrier_with_ua(ula_prefix, hops, dst, tail_func, None)
}

/// Wave 5 PR 11: Encodes a TI-LFA repair carrier using an explicit advertised [`veer_common::UaTable`]
/// when `ua_table == Some(tbl)` (for `ua_alloc = "local-index"` algos). Fails closed (`Err`) if any
/// `RepairHop::Adj(u, v)` is missing from `tbl` (leaves repair unprotected instead of aliasing).
pub fn encode_tilfa_repair_carrier_with_ua(
    ula_prefix: &str,
    hops: &[RepairHop],
    dst: NodeId,
    tail_func: Option<u16>,
    ua_table: Option<&veer_common::UaTable>,
) -> Result<Ipv6Addr, String> {
    let norm = ula_prefix.trim().trim_end_matches(':');
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&parse_prefix_bytes(norm)?);
    let mut slot = 2usize; // slots 2..=7 -> 6 available 16-bit slots
    let push_slot = |buf: &mut [u8; 16], s: &mut usize, val: u16| -> Result<(), String> {
        if *s >= 8 {
            return Err("TI-LFA repair carrier exceeds 6 uSID slots".to_string());
        }
        let off = *s * 2;
        buf[off..off + 2].copy_from_slice(&val.to_be_bytes());
        *s += 1;
        Ok(())
    };
    for h in hops {
        match *h {
            RepairHop::Node(n) => push_slot(&mut b, &mut slot, n.get())?,
            RepairHop::Adj(u, v) => {
                let ua_sid = match ua_table {
                    Some(tbl) => tbl.resolve(u, v).ok_or_else(|| {
                        format!("missing advertised local-index uA for adjacency ({u}->{v})")
                    })?,
                    None => flex_adj_func(v),
                };
                push_slot(&mut b, &mut slot, u.get())?;
                push_slot(&mut b, &mut slot, ua_sid)?;
            }
        }
    }
    // Append destination node if not already the last encoded Node hop.
    let ends_at_dst = matches!(hops.last(), Some(RepairHop::Node(n)) if *n == dst);
    if !ends_at_dst {
        push_slot(&mut b, &mut slot, dst.get())?;
    }
    if let Some(f) = tail_func {
        if f < 0xD000 {
            return Err(format!("tail function 0x{f:04x} must be >= 0xD000"));
        }
        push_slot(&mut b, &mut slot, f)?;
    }
    Ok(Ipv6Addr::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> BackendContext {
        let mut mn = BTreeMap::new();
        mn.insert(
            NodeId::new(2).unwrap(),
            ("mgre-sjc".to_string(), Ipv4Addr::new(10, 98, 112, 2), 1396),
        );
        let mut adj = BTreeMap::new();
        adj.insert(
            EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(4).unwrap()),
            2024,
        );
        let mut svc = BTreeMap::new();
        svc.insert(NodeId::new(4).unwrap(), 1104);
        BackendContext {
            route_proto: 199,
            sr_dev: "sr0".to_string(),
            usid_prefix: "fd7e:7e00".to_string(),
            full_prefix: "fd7e:7e0f".to_string(),
            service_func: 0xd010,
            mpls_neighbors: mn,
            mpls_adj_labels: adj,
            mpls_node_labels: svc,
            max_usid_containers: 1,
        }
    }

    fn sample_path(mtu: u16) -> AbstractPath {
        AbstractPath {
            hops: vec![
                NodeId::new(1).unwrap(),
                NodeId::new(2).unwrap(),
                NodeId::new(4).unwrap(),
            ],
            cost_ms: 83.0,
            path_rtt_ms: 168.0,
            min_capacity_mbps: 300.0,
            min_residual_mbps: 290.0,
            min_verified_mtu: mtu,
            all_mtu_verified: true,
        }
    }

    #[test]
    fn compensation_formula_matches_stage0_c1() {
        let ctx = test_ctx();
        let usid = Srv6UsidBackend
            .compile(
                &ctx,
                1010,
                Ipv4Addr::new(10, 99, 4, 0),
                24,
                &sample_path(1420),
            )
            .unwrap();
        assert_eq!(usid.route_mtu, 1444);
        assert_eq!(usid.inner_mtu, 1380);

        let full = (Srv6FullBackend { reduced: false })
            .compile(
                &ctx,
                1010,
                Ipv4Addr::new(10, 99, 4, 0),
                24,
                &sample_path(1420),
            )
            .unwrap();
        assert_eq!(full.route_mtu, 1420);
        assert_eq!(full.inner_mtu, 1340);

        let full_red_1 = Srv6FullBackend { reduced: true };
        assert_eq!(full_red_1.real_overhead(1), 40);

        let mpls = SrMplsBackend
            .compile(
                &ctx,
                1010,
                Ipv4Addr::new(10, 99, 4, 0),
                24,
                &sample_path(1420),
            )
            .unwrap();
        assert_eq!(mpls.inner_mtu, 1388);
        assert_eq!(mpls.route_mtu, 1396); // compensated: inner 1388 + 8B MPLS headroom
        assert_eq!(mpls.oif_name, "mgre-sjc");
    }

    #[test]
    fn usid_rejects_more_than_5_hops() {
        let hops: Vec<NodeId> = (1..=6).map(|i| NodeId::new(i).unwrap()).collect();
        assert!(encode_usid_carrier("fd7e:7e00", &hops, 0xd010).is_err());
    }

    #[test]
    fn max_hops_still_5() {
        assert_eq!(Srv6UsidBackend.max_hops(), 5);
    }

    #[test]
    fn container_overhead_40_64_80() {
        for h in 1..=5 {
            assert_eq!(usid_container_count(h), 1);
            assert_eq!(Srv6UsidBackend.real_overhead(h), 40);
        }
        for h in 6..=11 {
            assert_eq!(usid_container_count(h), 2);
            assert_eq!(Srv6UsidBackend.real_overhead(h), 64);
        }
        for h in 12..=17 {
            assert_eq!(usid_container_count(h), 3);
            assert_eq!(Srv6UsidBackend.real_overhead(h), 80);
        }
    }

    #[test]
    fn headroom_64_80_96_stage0_verified() {
        // Empirically verified in Joint Stage 0 S0-9 on Linux 6.12.117 LTS and 7.0.14.
        for h in 1..=5 {
            assert_eq!(Srv6UsidBackend.kernel_headroom(h), 64);
        }
        for h in 6..=11 {
            assert_eq!(Srv6UsidBackend.kernel_headroom(h), 80);
        }
        for h in 12..=17 {
            assert_eq!(Srv6UsidBackend.kernel_headroom(h), 96);
        }
    }

    #[test]
    fn encode_usid_carriers_multi_container_keeps_egress_func_together() {
        // 1..=5 hops match single-carrier encoder bit-for-bit.
        let h5: Vec<NodeId> = (2..=6).map(|i| NodeId::new(i).unwrap()).collect();
        assert_eq!(
            encode_usid_carriers("fd7e:7e00", &h5, 0xd010).unwrap(),
            vec![encode_usid_carrier("fd7e:7e00", &h5, 0xd010).unwrap()]
        );

        // 6 hops: Container 0 gets 5 transit nodes, Container 1 gets [egress=7, 0xd010] together!
        let h6: Vec<NodeId> = (2..=7).map(|i| NodeId::new(i).unwrap()).collect();
        let c6 = encode_usid_carriers("fd7e:7e00", &h6, 0xd010).unwrap();
        assert_eq!(c6.len(), 2);
        assert_eq!(c6[0], "fd7e:7e00:2:3:4:5:6:0".parse::<Ipv6Addr>().unwrap());
        assert_eq!(c6[1], "fd7e:7e00:7:d010::".parse::<Ipv6Addr>().unwrap());

        // 11 hops: Container 0 gets 6 transit nodes, Container 1 gets 4 transit + egress + func.
        let h11: Vec<NodeId> = (2..=12).map(|i| NodeId::new(i).unwrap()).collect();
        let c11 = encode_usid_carriers("fd7e:7e00", &h11, 0xd010).unwrap();
        assert_eq!(c11.len(), 2);
        assert_eq!(c11[0], "fd7e:7e00:2:3:4:5:6:7".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            c11[1],
            "fd7e:7e00:8:9:a:b:c:d010".parse::<Ipv6Addr>().unwrap()
        );

        // 12 hops: Container 0 gets 6, Container 1 gets 5, Container 2 gets [egress=13, 0xd010].
        let h12: Vec<NodeId> = (2..=13).map(|i| NodeId::new(i).unwrap()).collect();
        let c12 = encode_usid_carriers("fd7e:7e00", &h12, 0xd010).unwrap();
        assert_eq!(c12.len(), 3);
        assert_eq!(c12[0], "fd7e:7e00:2:3:4:5:6:7".parse::<Ipv6Addr>().unwrap());
        assert_eq!(c12[1], "fd7e:7e00:8:9:a:b:c:0".parse::<Ipv6Addr>().unwrap());
        assert_eq!(c12[2], "fd7e:7e00:d:d010::".parse::<Ipv6Addr>().unwrap());

        // 17 hops max; 18 hops rejected.
        let h17: Vec<NodeId> = (2..=18).map(|i| NodeId::new(i).unwrap()).collect();
        assert_eq!(
            encode_usid_carriers("fd7e:7e00", &h17, 0xd010)
                .unwrap()
                .len(),
            3
        );
        let h18: Vec<NodeId> = (2..=19).map(|i| NodeId::new(i).unwrap()).collect();
        assert!(encode_usid_carriers("fd7e:7e00", &h18, 0xd010).is_err());
    }

    #[test]
    fn flex_sid_and_tilfa_repair_carrier_encoding() {
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        let (loc, plen) = flex_node_locator_48("fd7e:7e80", n3).unwrap();
        assert_eq!(loc, "fd7e:7e80:3::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(plen, 48);
        assert!(flex_adj_func(n4) >= 0xD000);
        assert!(flex_sid_64("fd7e:7e80", n2, 0x1000).is_err());
        // F1 defense-in-depth: uA range 0xE000..=0xEFFF is forbidden at /64; uA installs at /48.
        assert!(flex_sid_64("fd7e:7e80", n2, flex_adj_func(n4)).is_err());
        let (ua_sid, ua_len) = flex_func_48("fd7e:7e80", flex_adj_func(n4)).unwrap();
        assert_eq!(ua_sid, "fd7e:7e80:e004::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(ua_len, 48);
        let (sid, slen) = flex_sid_64("fd7e:7e80", n2, 0xd010).unwrap();
        assert_eq!(sid, "fd7e:7e80:2:d010::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(slen, 64);

        let ctx = test_ctx();
        let route = compile_flex_policy_route(
            &ctx,
            "fd7e:7e80",
            1040,
            Ipv4Addr::new(10, 99, 4, 0),
            24,
            n4,
            0xd010,
            1420,
        )
        .unwrap();
        assert_eq!(route.inner_mtu, 1380);
        assert_eq!(route.route_mtu, 1444);

        // uN(3) + uA(2->4) + dst(4) + tail(0xd010) = 5 slots -> fits in 6 slots.
        let c = encode_tilfa_repair_carrier(
            "fd7e:7e80",
            &[RepairHop::Node(n3), RepairHop::Adj(n2, n4)],
            n4,
            Some(0xd010),
        )
        .unwrap();
        assert_eq!(
            c,
            "fd7e:7e80:3:2:e004:4:d010:0".parse::<Ipv6Addr>().unwrap()
        );

        // Overflow (> 6 slots) must error instead of truncating.
        let too_many = [
            RepairHop::Adj(n2, n3),
            RepairHop::Adj(n3, n4),
            RepairHop::Adj(n2, n4),
        ];
        assert!(encode_tilfa_repair_carrier("fd7e:7e80", &too_many, n4, Some(0xd010)).is_err());
    }

    #[test]
    fn multi_container_srv6_usid_compile_requires_opt_in_and_sets_64_80_overhead() {
        let mut ctx = test_ctx();
        let hops: Vec<NodeId> = (1..=8).map(|i| NodeId::new(i).unwrap()).collect(); // 7 node hops
        let path = AbstractPath {
            hops,
            cost_ms: 42.0,
            path_rtt_ms: 84.0,
            min_capacity_mbps: 1000.0,
            min_residual_mbps: 1000.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let bk = Srv6UsidBackend;
        // Disabled at max_usid_containers = 1.
        assert!(bk
            .compile(&ctx, 1010, Ipv4Addr::new(10, 99, 8, 0), 24, &path)
            .is_err());
        // Enabled at max_usid_containers = 2 -> 2 containers, 64 B real overhead, 80 B headroom.
        ctx.max_usid_containers = 2;
        let route = bk
            .compile(&ctx, 1010, Ipv4Addr::new(10, 99, 8, 0), 24, &path)
            .unwrap();
        assert_eq!(route.real_overhead, 64);
        assert_eq!(route.kernel_headroom, 80);
        assert_eq!(route.inner_mtu, 1356);
        assert_eq!(route.route_mtu, 1436);
        match route.encap {
            EncapSpec::Seg6 { reduced, ref segs } => {
                assert!(reduced);
                assert_eq!(segs.len(), 2);
            }
            _ => panic!("expected seg6 encap"),
        }
    }

    #[test]
    fn tilfa_uses_advertised_ua() {
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        // Colliding high NodeId: 0x1004 & 0x0FFF == 4 (would alias NodeId(4) under legacy flex_adj_func).
        let n_hi = NodeId::new(0x1004).unwrap();
        let mut entries = BTreeMap::new();
        entries.insert((n2, n_hi), 0xE019);
        let ua_tbl = veer_common::UaTable::from_entries(entries);

        // With advertised UaTable -> encodes exact advertised slot 0xE019 (NOT legacy 0xE004!).
        let carrier = encode_tilfa_repair_carrier_with_ua(
            "fd7e:7e80",
            &[RepairHop::Node(n3), RepairHop::Adj(n2, n_hi)],
            n_hi,
            Some(0xD010),
            Some(&ua_tbl),
        )
        .unwrap();
        assert_eq!(
            carrier,
            "fd7e:7e80:3:2:e019:1004:d010:0"
                .parse::<Ipv6Addr>()
                .unwrap()
        );

        // Missing StructureLsa / missing (n2 -> n3) entry in UaTable -> MUST fail closed (Err),
        // leaving the repair unprotected instead of silently aliasing.
        assert!(encode_tilfa_repair_carrier_with_ua(
            "fd7e:7e80",
            &[RepairHop::Adj(n2, n3)],
            n_hi,
            Some(0xD010),
            Some(&ua_tbl),
        )
        .is_err());
    }
}
