// SPDX-License-Identifier: MIT OR Apache-2.0
mod api;
mod compute;
mod dataplane_sync;
mod flex_runtime;
mod netns_io;
mod policy_guard;
mod runtime;
mod rx;
mod sbfd;
mod shipper;
mod wg_nat;

use std::path::PathBuf;

fn parse_args() -> Result<(PathBuf, bool), String> {
    let mut cfg = PathBuf::from("/etc/srv6-lab/agent.toml");
    let mut rollback = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => cfg = PathBuf::from(it.next().ok_or("missing --config path")?),
            "--rollback" => rollback = true,
            "-h" | "--help" => {
                println!("te-agent --config <path/to/agent.toml> [--rollback]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
    }
    Ok((cfg, rollback))
}

fn main() -> Result<(), String> {
    let (cfg_path, rollback_mode) = parse_args()?;
    runtime::run_agent(cfg_path, rollback_mode)
}

#[cfg(test)]
mod tests {
    use crate::dataplane_sync::compile_policy_route;
    use std::collections::BTreeMap;
    use te_common::{AbstractPath, NodeId, ObjectiveKind};
    use te_dataplane::{create_backend, BackendContext};
    use te_common::{Color, DataplaneKind, PolicyRule};

    #[test]
    fn service_chain_sids_recomputes_mtu() {
        let ctx = BackendContext {
            route_proto: 199,
            sr_dev: "sr0".to_string(),
            usid_prefix: "fd7e:7e00".to_string(),
            full_prefix: "fd7e:7e0f".to_string(),
            service_func: 0xd010,
            mpls_neighbors: BTreeMap::new(),
            mpls_adj_labels: BTreeMap::new(),
            mpls_node_labels: BTreeMap::new(),
        };
        let rule = PolicyRule {
            name: "sc-test".to_string(),
            endpoint: NodeId::new(4).unwrap(),
            color: Color(10),
            objective: ObjectiveKind::MinLatency,
            dst_prefix: "10.99.4.0/24".to_string(),
            table_id: 1010,
            backend: Some(DataplaneKind::Srv6Full),
            min_capacity_mbps: None,
            max_loss_ratio: 0.02,
            fast_probe_dst: None,
            fast_probe_src: None,
            primary_probe_table: None,
            backup_probe_table: None,
            use_residual_bw: false,
            service_func: None,
            service_chain_sids: vec!["fd7e:7e0f:2::d050".to_string()],
            flex_algo: None,
        };
        let path = AbstractPath {
            hops: vec![
                NodeId::new(1).unwrap(),
                NodeId::new(2).unwrap(),
                NodeId::new(4).unwrap(),
            ],
            cost_ms: 80.0,
            path_rtt_ms: 160.0,
            min_capacity_mbps: 300.0,
            min_residual_mbps: 300.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let backend = create_backend(DataplaneKind::Srv6Full);
        let route = compile_policy_route(
            backend.as_ref(),
            &ctx,
            &rule,
            1010,
            std::net::Ipv4Addr::new(10, 99, 4, 0),
            24,
            &path,
        )
        .unwrap();
        // 1 chain SID + 2 path SIDs = 3 SIDs -> overhead = 40 + 8 + 48 = 96 B, inner = 1420 - 96 = 1324 B.
        assert_eq!(route.real_overhead, 96);
        assert_eq!(route.inner_mtu, 1324);
        assert_eq!(route.route_mtu, 1420);
    }
}
