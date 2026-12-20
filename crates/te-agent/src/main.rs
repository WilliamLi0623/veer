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

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvocationMode {
    Veerd,
    LegacyAgent,
    LegacyProbe,
}

fn resolve_invocation(arg0: Option<&str>) -> InvocationMode {
    let base = arg0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("veerd");
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    match stem {
        "te-agent" => InvocationMode::LegacyAgent,
        "te-probe" => InvocationMode::LegacyProbe,
        _ => InvocationMode::Veerd,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedArgs {
    config: PathBuf,
    rollback: bool,
    probe_only: bool,
    so_timestamping: bool,
    used_default_veerd_cfg: bool,
}

enum ParseOutcome {
    Run(ParsedArgs),
    ExitZero,
}

fn print_usage(mode: InvocationMode) {
    match mode {
        InvocationMode::LegacyProbe => {
            println!("te-probe --config <path/to/probe.toml> [--so-timestamping]");
        }
        InvocationMode::LegacyAgent => {
            println!("te-agent --config <path/to/agent.toml> [--rollback]");
        }
        InvocationMode::Veerd => {
            println!("veerd --config <path/to/veerd.toml> [--rollback] [--probe-only] [--so-timestamping]");
            println!("  (multi-call compat: symlink as te-agent or te-probe)");
        }
    }
}

fn parse_args_from(mode: InvocationMode, args: &[String]) -> Result<ParseOutcome, String> {
    let mut cfg: Option<PathBuf> = None;
    let mut rollback = false;
    let mut probe_only = mode == InvocationMode::LegacyProbe;
    let mut so_timestamping = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "missing --config path".to_string())?;
                cfg = Some(PathBuf::from(p));
                i += 2;
            }
            "--rollback" => {
                rollback = true;
                i += 1;
            }
            "--probe-only" => {
                probe_only = true;
                i += 1;
            }
            "--so-timestamping" => {
                so_timestamping = true;
                i += 1;
            }
            "-V" | "--version" => {
                let name = match mode {
                    InvocationMode::Veerd => "veerd",
                    InvocationMode::LegacyAgent => "te-agent",
                    InvocationMode::LegacyProbe => "te-probe",
                };
                println!("{name} {}", env!("CARGO_PKG_VERSION"));
                return Ok(ParseOutcome::ExitZero);
            }
            "-h" | "--help" => {
                print_usage(mode);
                return Ok(ParseOutcome::ExitZero);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
    }
    if probe_only && rollback {
        return Err("--rollback is not supported with --probe-only".to_string());
    }
    if so_timestamping && !probe_only {
        return Err("--so-timestamping is only valid with --probe-only (or te-probe)".to_string());
    }
    let used_default_veerd_cfg =
        mode == InvocationMode::Veerd && !probe_only && cfg.is_none();
    let config = cfg.unwrap_or_else(|| match (mode, probe_only) {
        (InvocationMode::LegacyProbe, _) => PathBuf::from("/etc/srv6-lab/probe.toml"),
        (InvocationMode::LegacyAgent, false) => PathBuf::from("/etc/srv6-lab/agent.toml"),
        (_, true) => PathBuf::from("/etc/veer/probe.toml"),
        (InvocationMode::Veerd, false) => PathBuf::from("/etc/veer/veerd.toml"),
    });
    Ok(ParseOutcome::Run(ParsedArgs {
        config,
        rollback,
        probe_only,
        so_timestamping,
        used_default_veerd_cfg,
    }))
}

fn main() -> Result<(), String> {
    let mut all_args = std::env::args();
    let arg0 = all_args.next();
    let rest: Vec<String> = all_args.collect();
    let mode = resolve_invocation(arg0.as_deref());
    let parsed = match parse_args_from(mode, &rest)? {
        ParseOutcome::ExitZero => return Ok(()),
        ParseOutcome::Run(p) => p,
    };
    if parsed.used_default_veerd_cfg
        && !parsed.config.exists()
        && Path::new("/etc/srv6-lab/agent.toml").exists()
    {
        eprintln!(
            "MIGRATION HINT: found legacy /etc/srv6-lab/agent.toml while {} is missing.",
            parsed.config.display()
        );
        eprintln!(
            "  Copy it to /etc/veer/veerd.toml (chmod 600) or pass --config /etc/srv6-lab/agent.toml."
        );
        eprintln!("  Existing /etc/srv6-lab/agent.toml was left untouched.");
    }
    if parsed.probe_only {
        te_probe::runner::run_probe_daemon(parsed.config, parsed.so_timestamping)
    } else {
        runtime::run_agent(parsed.config, parsed.rollback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_sync::compile_policy_route;
    use std::collections::BTreeMap;
    use te_common::{AbstractPath, Color, DataplaneKind, NodeId, ObjectiveKind, PolicyRule};
    use te_dataplane::{create_backend, BackendContext};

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

    #[test]
    fn multicall_argv0_and_probe_only_parsing() {
        assert_eq!(resolve_invocation(Some("/usr/bin/veerd")), InvocationMode::Veerd);
        assert_eq!(resolve_invocation(Some("/usr/bin/te-agent")), InvocationMode::LegacyAgent);
        assert_eq!(resolve_invocation(Some("/usr/bin/te-probe")), InvocationMode::LegacyProbe);
        assert_eq!(resolve_invocation(Some("te-probe.exe")), InvocationMode::LegacyProbe);

        let ParseOutcome::Run(p_veerd) = parse_args_from(InvocationMode::Veerd, &[]).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(p_veerd.config, PathBuf::from("/etc/veer/veerd.toml"));
        assert!(!p_veerd.probe_only);
        assert!(p_veerd.used_default_veerd_cfg);

        let ParseOutcome::Run(p_agent) = parse_args_from(InvocationMode::LegacyAgent, &[]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(p_agent.config, PathBuf::from("/etc/srv6-lab/agent.toml"));
        assert!(!p_agent.probe_only);

        let probe_args = vec!["--so-timestamping".to_string()];
        let ParseOutcome::Run(p_probe) =
            parse_args_from(InvocationMode::LegacyProbe, &probe_args).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(p_probe.config, PathBuf::from("/etc/srv6-lab/probe.toml"));
        assert!(p_probe.probe_only);
        assert!(p_probe.so_timestamping);

        let combo_args = vec!["--probe-only".to_string(), "--so-timestamping".to_string()];
        let ParseOutcome::Run(p_combo) =
            parse_args_from(InvocationMode::Veerd, &combo_args).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(p_combo.config, PathBuf::from("/etc/veer/probe.toml"));
        assert!(p_combo.probe_only);
        assert!(p_combo.so_timestamping);

        assert!(parse_args_from(
            InvocationMode::Veerd,
            &["--probe-only".to_string(), "--rollback".to_string()]
        )
        .is_err());
    }
}
