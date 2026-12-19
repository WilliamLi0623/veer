use crate::{DataplaneBackend, DesiredRoute, EncapSpec};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use te_common::{AbstractPath, DataplaneKind, EdgeKey, NodeId};

#[derive(Debug, Clone)]
pub struct BackendContext {
    pub route_proto: u8,
    pub sr_dev: String,
    pub usid_prefix: String,
    pub full_prefix: String,
    pub service_func: u16,
    /// Maps first-hop peer NodeId -> (iface_name, peer_ipv4_for_mpls_nexthop).
    pub direct_neighbors: BTreeMap<NodeId, (String, Ipv4Addr)>,
    /// Optional explicit MPLS adjacency labels keyed by EdgeKey.
    pub mpls_adj_labels: BTreeMap<EdgeKey, u32>,
    /// Optional explicit MPLS node service labels keyed by NodeId.
    pub mpls_node_labels: BTreeMap<NodeId, u32>,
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

/// Packs a NEXT-C-SID uSID carrier (`lblen=32, nflen=16`, up to 5 node hops + 1 function slot).
pub fn encode_usid_carrier(prefix: &str, transit_and_egress: &[NodeId], func: u16) -> Result<Ipv6Addr, String> {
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
    let mut slot = 2usize; // 16-bit slot index (0,1 = 32-bit block)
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

fn compensated_route_mtu(min_underlay_mtu: u16, real_overhead: u16, kernel_headroom: u16) -> (u32, u16) {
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
        5
    }
    fn real_overhead(&self, _hops: usize) -> u16 {
        40 // fixed IPv6 header, zero SRH
    }
    fn kernel_headroom(&self, _hops: usize) -> u16 {
        64 // observed in Stage 0 C1: kernel seg6 encap.red single-SID deducts 64 B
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
        let carrier = encode_usid_carrier(&ctx.usid_prefix, &path.hops[1..], ctx.service_func)?;
        let real = self.real_overhead(path.hops.len() - 1);
        let headroom = self.kernel_headroom(path.hops.len() - 1);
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
                segs: vec![carrier],
            },
            backend: self.kind(),
        })
    }
    fn human_summary(&self, route: &DesiredRoute) -> String {
        match &route.encap {
            EncapSpec::Seg6 { segs, .. } => {
                format!("srv6-usid encap.red [{}] mtu={} (inner={})", segs[0], route.route_mtu, route.inner_mtu)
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
            40 + 8 + 16 * (s - 1)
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
                let list = segs.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(",");
                format!("srv6-full {mode} [{list}] mtu={} (inner={})", route.route_mtu, route.inner_mtu)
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
        let (iface, gw) = ctx
            .direct_neighbors
            .get(&first_hop)
            .ok_or_else(|| format!("missing direct MPLS neighbor config for node {first_hop}"))?
            .clone();

        let mut labels = Vec::new();
        // Intermediate hops use Adj-SID labels: (u,v) -> explicit or 2000 + u*10 + v
        for w in path.hops[1..].windows(2) {
            let ek = EdgeKey::new(w[0], w[1]);
            let adj_lbl = ctx
                .mpls_adj_labels
                .get(&ek)
                .copied()
                .unwrap_or_else(|| 2000 + (w[0].get() as u32) * 10 + (w[1].get() as u32));
            labels.push(adj_lbl);
        }
        // Final egress VRF service label: explicit or 1100 + endpoint
        let egress = *path.hops.last().unwrap();
        let svc_lbl = ctx
            .mpls_node_labels
            .get(&egress)
            .copied()
            .unwrap_or_else(|| 1100 + egress.get() as u32);
        labels.push(svc_lbl);

        let real = self.real_overhead(labels.len());
        let inner = path.min_verified_mtu.max(1280).saturating_sub(real);
        Ok(DesiredRoute {
            table_id,
            dst,
            prefix_len,
            proto: ctx.route_proto,
            route_mtu: inner as u32,
            inner_mtu: inner,
            real_overhead: real,
            kernel_headroom: real,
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
            EncapSpec::Mpls { labels, gateway, oif_name } => {
                let s = labels.iter().map(|l| l.to_string()).collect::<Vec<_>>().join("/");
                format!("sr-mpls [{s}] via {gateway} dev {oif_name} mtu={}", route.route_mtu)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> BackendContext {
        let mut dn = BTreeMap::new();
        dn.insert(
            NodeId::new(2).unwrap(),
            ("mgre-sjc".to_string(), Ipv4Addr::new(10, 98, 112, 2)),
        );
        BackendContext {
            route_proto: 199,
            sr_dev: "sr0".to_string(),
            usid_prefix: "fd7e:7e00".to_string(),
            full_prefix: "fd7e:7e0f".to_string(),
            service_func: 0xd010,
            direct_neighbors: dn,
            mpls_adj_labels: BTreeMap::new(),
            mpls_node_labels: BTreeMap::new(),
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
        let usid = Srv6UsidBackend.compile(&ctx, 1010, Ipv4Addr::new(10, 99, 4, 0), 24, &sample_path(1420)).unwrap();
        assert_eq!(usid.route_mtu, 1444);
        assert_eq!(usid.inner_mtu, 1380);
        assert_eq!(
            usid.encap,
            EncapSpec::Seg6 {
                reduced: true,
                segs: vec!["fd7e:7e00:2:4:d010::".parse().unwrap()]
            }
        );

        let full = (Srv6FullBackend { reduced: false })
            .compile(&ctx, 1010, Ipv4Addr::new(10, 99, 4, 0), 24, &sample_path(1420))
            .unwrap();
        assert_eq!(full.route_mtu, 1420);
        assert_eq!(full.inner_mtu, 1340);

        let full_red = (Srv6FullBackend { reduced: true })
            .compile(&ctx, 1010, Ipv4Addr::new(10, 99, 4, 0), 24, &sample_path(1420))
            .unwrap();
        assert_eq!(full_red.route_mtu, 1436);
        assert_eq!(full_red.inner_mtu, 1356);

        let mpls = SrMplsBackend
            .compile(&ctx, 1010, Ipv4Addr::new(10, 99, 4, 0), 24, &sample_path(1396))
            .unwrap();
        assert_eq!(mpls.route_mtu, 1388);
        assert_eq!(
            mpls.encap,
            EncapSpec::Mpls {
                labels: vec![2024, 1104],
                gateway: Ipv4Addr::new(10, 98, 112, 2),
                oif_name: "mgre-sjc".to_string()
            }
        );
    }

    #[test]
    fn usid_rejects_more_than_5_hops() {
        let hops: Vec<NodeId> = (1..=6).map(|i| NodeId::new(i).unwrap()).collect();
        assert!(encode_usid_carrier("fd7e:7e00", &hops, 0xd010).is_err());
    }
}
