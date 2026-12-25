// SPDX-License-Identifier: MIT OR Apache-2.0
mod api;
mod compute;
mod data_liveness;
mod dataplane_sync;
mod flex_runtime;
mod identity_rt;
mod l2_runtime;
mod netns_io;
mod planner;
mod policy_guard;
mod pqk;
mod relay;
mod runtime;
mod rx;
mod sbfd;
mod shipper;
mod transport_runtime;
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
    check_config: bool,
    json: bool,
    cli_mode: Option<veer_common::ExecutionMode>,
    used_default_veerd_cfg: bool,
}

enum ParseOutcome {
    Run(ParsedArgs),
    ExitZero,
}

fn print_usage(mode: InvocationMode) {
    match mode {
        InvocationMode::LegacyProbe => {
            println!("te-probe --config <path/to/probe.toml> [--so-timestamping] [--check-config [--json]]");
        }
        InvocationMode::LegacyAgent => {
            println!("te-agent --config <path/to/agent.toml> [--mode observe|simulate|apply] [--rollback] [--check-config [--json]]");
        }
        InvocationMode::Veerd => {
            println!("veerd --config <path/to/veerd.toml> [--mode observe|simulate|apply] [--rollback] [--check-config [--json]] [--probe-only] [--so-timestamping]");
            println!("  (multi-call compat: symlink as te-agent or te-probe)");
        }
    }
}

fn parse_args_from(mode: InvocationMode, args: &[String]) -> Result<ParseOutcome, String> {
    let mut cfg: Option<PathBuf> = None;
    let mut rollback = false;
    let mut probe_only = mode == InvocationMode::LegacyProbe;
    let mut so_timestamping = false;
    let mut check_config = false;
    let mut json = false;
    let mut cli_mode: Option<veer_common::ExecutionMode> = None;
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
            "--mode" => {
                let m = args.get(i + 1).ok_or_else(|| {
                    "missing value for --mode (observe|simulate|apply)".to_string()
                })?;
                cli_mode = Some(veer_common::ExecutionMode::parse_cli(m)?);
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
            "--check-config" => {
                check_config = true;
                i += 1;
            }
            "--json" => {
                json = true;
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
    if probe_only && cli_mode.is_some() {
        return Err("--mode cannot be combined with deprecated --probe-only".to_string());
    }
    if rollback && cli_mode.is_some() {
        return Err("--mode cannot be combined with --rollback".to_string());
    }
    if check_config && rollback {
        return Err("--check-config cannot be combined with --rollback".to_string());
    }
    if json && !check_config {
        return Err("--json is only valid with --check-config".to_string());
    }
    if so_timestamping && !probe_only {
        return Err("--so-timestamping is only valid with --probe-only (or te-probe)".to_string());
    }
    let used_default_veerd_cfg = mode == InvocationMode::Veerd && !probe_only && cfg.is_none();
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
        check_config,
        json,
        cli_mode,
        used_default_veerd_cfg,
    }))
}

#[derive(serde::Serialize)]
struct CheckConfigOutput {
    ok: bool,
    schema: &'static str,
    config: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    netns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    adjacencies: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_transport_adjacencies: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policies: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flex_algos: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scale: Option<veer_common::scale::ScaleSummary>,
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct ValidatedCfgSummary {
    node_id: u16,
    node_name: String,
    netns: String,
    backend: Option<&'static str>,
    execution_mode: Option<&'static str>,
    adjacencies: usize,
    multi_transport_adjacencies: usize,
    policies: Option<usize>,
    flex_algos: Option<usize>,
    allow_nonzero_nf_hooks: bool,
    scale: Option<veer_common::scale::ScaleSummary>,
    scale_warnings: Vec<String>,
}

fn check_config_report(
    config: &Path,
    probe_only: bool,
    cli_mode: Option<veer_common::ExecutionMode>,
) -> CheckConfigOutput {
    let schema = if probe_only { "probe" } else { "agent" };
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warnings = Vec::new();
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(config) {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o077) != 0 {
            warnings.push(format!(
                "config file permissions {:04o} are group/world accessible (recommend chmod 600)",
                meta.mode() & 0o7777
            ));
        }
    }
    let res: Result<ValidatedCfgSummary, String> = if probe_only {
        veer_common::ProbeConfig::from_file(config).map(|c| ValidatedCfgSummary {
            node_id: c.node_id.get(),
            node_name: c.node_name,
            netns: c.netns,
            backend: None,
            execution_mode: Some(veer_common::ExecutionMode::Observe.as_str()),
            adjacencies: c.adjacencies.len(),
            multi_transport_adjacencies: c
                .adjacencies
                .iter()
                .filter(|a| a.has_extra_transports())
                .count(),
            policies: None,
            flex_algos: None,
            allow_nonzero_nf_hooks: c.allow_nonzero_nf_hooks,
            scale: None,
            scale_warnings: Vec::new(),
        })
    } else {
        veer_common::AgentConfig::from_file(config).map(|c| {
            let scale_rep = veer_common::scale::assess(&c);
            let mut scale_warnings: Vec<String> = scale_rep
                .findings
                .iter()
                .filter(|f| f.severity != veer_common::scale::ScaleSeverity::Info)
                .map(|f| format!("[{}] {}", f.id, f.detail))
                .collect();
            for sid_w in veer_common::sid_space::audit_config_sid_partition(&c) {
                scale_warnings.push(format!("[sid_partition] {sid_w}"));
            }
            ValidatedCfgSummary {
                node_id: c.probe.node_id.get(),
                node_name: c.probe.node_name,
                netns: c.probe.netns,
                backend: Some(c.default_backend.as_str()),
                execution_mode: Some(
                    veer_common::ExecutionMode::effective(cli_mode, c.execution_mode).as_str(),
                ),
                adjacencies: c.probe.adjacencies.len(),
                multi_transport_adjacencies: c
                    .probe
                    .adjacencies
                    .iter()
                    .filter(|a| a.has_extra_transports())
                    .count(),
                policies: Some(c.policies.len()),
                flex_algos: Some(c.flex_algos.len()),
                allow_nonzero_nf_hooks: c.probe.allow_nonzero_nf_hooks,
                scale: Some(scale_rep.summary),
                scale_warnings,
            }
        })
    };

    match res {
        Ok(s) => {
            warnings.extend(s.scale_warnings);
            #[cfg(target_os = "linux")]
            match std::fs::read_to_string("/proc/sys/net/netfilter/nf_hooks_lwtunnel") {
                Ok(raw) if raw.trim() != "0" && !s.allow_nonzero_nf_hooks => {
                    return CheckConfigOutput {
                        ok: false,
                        schema,
                        config: config.display().to_string(),
                        node_id: Some(s.node_id),
                        node_name: Some(s.node_name),
                        netns: Some(s.netns),
                        backend: s.backend,
                        execution_mode: s.execution_mode,
                        adjacencies: Some(s.adjacencies),
                        multi_transport_adjacencies: Some(s.multi_transport_adjacencies),
                        policies: s.policies,
                        flex_algos: s.flex_algos,
                        scale: s.scale,
                        warnings,
                        error: Some(format!(
                            "guardrail tripped: net.netfilter.nf_hooks_lwtunnel={}",
                            raw.trim()
                        )),
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    warnings.push(
                        "net.netfilter.nf_hooks_lwtunnel not present (nf_conntrack not loaded)"
                            .to_string(),
                    );
                }
                _ => {}
            }
            let _ = s.allow_nonzero_nf_hooks;
            CheckConfigOutput {
                ok: true,
                schema,
                config: config.display().to_string(),
                node_id: Some(s.node_id),
                node_name: Some(s.node_name),
                netns: Some(s.netns),
                backend: s.backend,
                execution_mode: s.execution_mode,
                adjacencies: Some(s.adjacencies),
                multi_transport_adjacencies: Some(s.multi_transport_adjacencies),
                policies: s.policies,
                flex_algos: s.flex_algos,
                scale: s.scale,
                warnings,
                error: None,
            }
        }
        Err(err) => CheckConfigOutput {
            ok: false,
            schema,
            config: config.display().to_string(),
            node_id: None,
            node_name: None,
            netns: None,
            backend: None,
            execution_mode: None,
            adjacencies: None,
            multi_transport_adjacencies: None,
            policies: None,
            flex_algos: None,
            scale: None,
            warnings,
            error: Some(err),
        },
    }
}

fn run_check_config(
    config: &Path,
    probe_only: bool,
    cli_mode: Option<veer_common::ExecutionMode>,
    json: bool,
) -> Result<(), String> {
    let out = check_config_report(config, probe_only, cli_mode);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        if !out.ok {
            std::process::exit(1);
        }
        return Ok(());
    }
    if out.ok {
        println!(
            "CONFIG OK ({}): node={}({}) netns={} adjs={} policies={}",
            out.schema,
            out.node_id.unwrap_or(0),
            out.node_name.as_deref().unwrap_or(""),
            out.netns.as_deref().unwrap_or(""),
            out.adjacencies.unwrap_or(0),
            out.policies.unwrap_or(0),
        );
        for w in &out.warnings {
            eprintln!("WARN: {w}");
        }
        Ok(())
    } else {
        Err(out
            .error
            .unwrap_or_else(|| "config validation failed".to_string()))
    }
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
    if parsed.check_config {
        return run_check_config(
            &parsed.config,
            parsed.probe_only,
            parsed.cli_mode,
            parsed.json,
        );
    }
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
        eprintln!(
            "DEPRECATION WARNING: --probe-only / te-probe is deprecated in v0.3; prefer `veerd --mode observe --config <veerd.toml>`."
        );
        veer_probe::runner::run_probe_daemon(parsed.config, parsed.so_timestamping)
    } else {
        runtime::run_agent(parsed.config, parsed.rollback, parsed.cli_mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_sync::compile_policy_route;
    use std::collections::BTreeMap;
    use veer_common::{AbstractPath, Color, DataplaneKind, NodeId, ObjectiveKind, PolicyRule};
    use veer_dataplane::{create_backend, BackendContext};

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
            max_usid_containers: 1,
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
            low_capacity_penalty_ms: None,
            max_loss_ratio: 0.02,
            fast_probe_dst: None,
            fast_probe_src: None,
            primary_probe_table: None,
            backup_probe_table: None,
            use_residual_bw: false,
            service_func: None,
            service_chain_sids: vec!["fd7e:7e0f:2::d050".to_string()],
            min_path_mtu: None,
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
        assert_eq!(
            resolve_invocation(Some("/usr/bin/veerd")),
            InvocationMode::Veerd
        );
        assert_eq!(
            resolve_invocation(Some("/usr/bin/te-agent")),
            InvocationMode::LegacyAgent
        );
        assert_eq!(
            resolve_invocation(Some("/usr/bin/te-probe")),
            InvocationMode::LegacyProbe
        );
        assert_eq!(
            resolve_invocation(Some("te-probe.exe")),
            InvocationMode::LegacyProbe
        );

        let ParseOutcome::Run(p_veerd) = parse_args_from(InvocationMode::Veerd, &[]).unwrap()
        else {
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

        assert!(parse_args_from(
            InvocationMode::Veerd,
            &["--check-config".to_string(), "--rollback".to_string()]
        )
        .is_err());
        assert!(parse_args_from(
            InvocationMode::Veerd,
            &[
                "--mode".to_string(),
                "simulate".to_string(),
                "--rollback".to_string()
            ]
        )
        .is_err());
        assert!(parse_args_from(
            InvocationMode::Veerd,
            &[
                "--mode".to_string(),
                "observe".to_string(),
                "--probe-only".to_string()
            ]
        )
        .is_err());
        let ParseOutcome::Run(sim) = parse_args_from(
            InvocationMode::Veerd,
            &["--mode".to_string(), "simulate".to_string()],
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(sim.cli_mode, Some(veer_common::ExecutionMode::Simulate));
        assert!(parse_args_from(InvocationMode::Veerd, &["--json".to_string()]).is_err());

        let ParseOutcome::Run(cc) = parse_args_from(
            InvocationMode::Veerd,
            &[
                "--config".to_string(),
                "/tmp/a.toml".to_string(),
                "--check-config".to_string(),
                "--json".to_string(),
            ],
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(cc.check_config);
        assert!(cc.json);

        // Validate real check_config_report on a valid and an invalid temp file.
        let p_ok = std::env::temp_dir().join(format!("veer-chk-ok-{}.toml", std::process::id()));
        let valid_toml = r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
adjacencies = []
"#;
        std::fs::write(&p_ok, valid_toml).unwrap();
        let rep_ok = check_config_report(&p_ok, false, None);
        assert!(rep_ok.ok, "expected ok, got {:?}", rep_ok.error);
        assert_eq!(rep_ok.node_id, Some(1));
        assert_eq!(rep_ok.execution_mode, Some("apply"));
        let rep_obs = check_config_report(&p_ok, false, Some(veer_common::ExecutionMode::Observe));
        assert_eq!(rep_obs.execution_mode, Some("observe"));
        assert!(!serde_json::to_string(&rep_ok).unwrap().contains("01020304"));
        let _ = std::fs::remove_file(&p_ok);

        let p_bad = std::env::temp_dir().join(format!("veer-chk-bad-{}.toml", std::process::id()));
        std::fs::write(&p_bad, "not valid toml = = =").unwrap();
        let rep_bad = check_config_report(&p_bad, false, None);
        assert!(!rep_bad.ok);
        assert!(rep_bad.error.is_some());
        let _ = std::fs::remove_file(&p_bad);
    }

    #[test]
    fn check_config_stays_ok_but_warns_above_the_lsa_origin_cap() {
        let path = std::env::temp_dir().join(format!("veer-chk-l3-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            r#"
[identity]
mode = "enforce"
node_key_path = "/etc/veer/node.key"
registry_path = "/etc/veer/registry.toml"
mesh_admin_pk = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
wire_epoch = "auto"

[probe]
node_id = 10
node_name = "n10"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
max_nodes = 300
adjacencies = []
"#,
        )
        .unwrap();
        let rep = check_config_report(&path, false, None);
        let _ = std::fs::remove_file(&path);
        assert!(
            rep.ok,
            "a config that loads today must keep loading: {:?}",
            rep.error
        );
        assert!(
            rep.warnings.iter().any(|w| w.starts_with("[L3]")),
            "{:?}",
            rep.warnings
        );
    }
}
