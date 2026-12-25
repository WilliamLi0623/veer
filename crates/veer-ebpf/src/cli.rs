// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{
    build_xdp_bench_packet, del_flow_rule, del_lpm_v4_rule, read_color_stats, read_end_bpf_stats,
    read_oif_stats, run_xdp_test_run_opts, set_default_color, set_dscp_color, set_flow_rule,
    set_lpm_v4_rule, set_probe_port, set_sbfd_port, sync_feature_flags, sync_sid_prefixes,
    verify_xdp_test_run_output, ColorStatsSnapshot, EndBpfStats, OifStatEntry, DEFAULT_END_BPF_PIN,
    DEFAULT_PIN_DIR,
};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};

fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip_s, len_s) = s
        .split_once('/')
        .ok_or_else(|| format!("expected a.b.c.d/len, got '{s}'"))?;
    let ip: Ipv4Addr = ip_s.parse().map_err(|e| format!("bad IP '{ip_s}': {e}"))?;
    let len: u8 = len_s
        .parse()
        .map_err(|e| format!("bad prefixlen '{len_s}': {e}"))?;
    if len > 32 {
        return Err(format!("prefixlen {len} > 32"));
    }
    Ok((ip, len))
}

fn parse_sid_prefix(s: &str) -> Result<(Ipv6Addr, u8), String> {
    let norm = s.trim().trim_end_matches(':');
    let addr: Ipv6Addr = format!("{norm}::")
        .parse()
        .map_err(|e| format!("bad IPv6 SRv6 prefix '{s}': {e}"))?;
    Ok((addr, 32))
}

fn parse_proto(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmp" => Ok(1),
        other => other
            .parse::<u8>()
            .map_err(|_| format!("invalid proto '{other}' (use tcp|udp|icmp|0..255)")),
    }
}

fn take_opt<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {name}"))?;
            return Ok(Some(v.as_str()));
        }
        i += 1;
    }
    Ok(None)
}

fn validate_allowed_color(color: u32, allow_custom: bool) -> Result<(), String> {
    if allow_custom || matches!(color, 0 | 10 | 20 | 30) {
        return Ok(());
    }
    Err(format!(
        "refusing non-standard color {color} (expected 0|10|20|30; pass --allow-custom-color to override)"
    ))
}

fn check_unknown_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_flags.contains(&a) {
            if i + 1 >= args.len() {
                return Err(format!("missing value for {a}"));
            }
            i += 2;
        } else if bool_flags.contains(&a) {
            i += 1;
        } else {
            return Err(format!("unknown argument '{a}'"));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct StatsReport {
    color_stats: ColorStatsSnapshot,
    oif_stats: Vec<OifStatEntry>,
    end_bpf_stats: Option<EndBpfStats>,
}

fn print_prom(r: &StatsReport) {
    println!("# TYPE te_ebpf_color_packets_total counter");
    println!(
        "te_ebpf_color_packets_total{{color=\"0\"}} {}",
        r.color_stats.unclassified.packets
    );
    println!(
        "te_ebpf_color_packets_total{{color=\"10\"}} {}",
        r.color_stats.color10.packets
    );
    println!(
        "te_ebpf_color_packets_total{{color=\"20\"}} {}",
        r.color_stats.color20.packets
    );
    println!(
        "te_ebpf_color_packets_total{{color=\"30\"}} {}",
        r.color_stats.color30.packets
    );
    println!(
        "te_ebpf_color_packets_total{{color=\"other\"}} {}",
        r.color_stats.other.packets
    );
    println!("# TYPE te_ebpf_security_drops_total counter");
    println!(
        "te_ebpf_security_drops_total {}",
        r.color_stats.security_drops.packets
    );
    println!("# TYPE te_ebpf_color_bytes_total counter");
    println!(
        "te_ebpf_color_bytes_total{{color=\"0\"}} {}",
        r.color_stats.unclassified.bytes
    );
    println!(
        "te_ebpf_color_bytes_total{{color=\"10\"}} {}",
        r.color_stats.color10.bytes
    );
    println!(
        "te_ebpf_color_bytes_total{{color=\"20\"}} {}",
        r.color_stats.color20.bytes
    );
    println!(
        "te_ebpf_color_bytes_total{{color=\"30\"}} {}",
        r.color_stats.color30.bytes
    );
    println!(
        "te_ebpf_color_bytes_total{{color=\"other\"}} {}",
        r.color_stats.other.bytes
    );
    println!("# TYPE te_ebpf_oif_packets_total counter");
    for e in &r.oif_stats {
        if e.ifindex == crate::OIF_OVERFLOW_IFINDEX {
            println!(
                "te_ebpf_oif_packets_total{{ifindex=\"other\",bucket=\"{}\"}} {}",
                e.bucket, e.packets
            );
        } else {
            println!(
                "te_ebpf_oif_packets_total{{ifindex=\"{}\",bucket=\"{}\"}} {}",
                e.ifindex, e.bucket, e.packets
            );
        }
    }
    println!("# TYPE te_ebpf_oif_bytes_total counter");
    for e in &r.oif_stats {
        if e.ifindex == crate::OIF_OVERFLOW_IFINDEX {
            println!(
                "te_ebpf_oif_bytes_total{{ifindex=\"other\",bucket=\"{}\"}} {}",
                e.bucket, e.bytes
            );
        } else {
            println!(
                "te_ebpf_oif_bytes_total{{ifindex=\"{}\",bucket=\"{}\"}} {}",
                e.ifindex, e.bucket, e.bytes
            );
        }
    }
    if let Some(ref eb) = r.end_bpf_stats {
        println!("# TYPE te_end_bpf_packets_total counter");
        println!(
            "te_end_bpf_packets_total{{result=\"ok\"}} {}",
            eb.ok.packets
        );
        println!(
            "te_end_bpf_packets_total{{result=\"err\"}} {}",
            eb.err.packets
        );
    }
}

fn usage() {
    println!("Usage: veerctl ebpf [--pin-dir <dir>] <cmd> [opts] (compat: te-ebpf-ctl [--pin-dir <dir>] <cmd> [opts])");
    println!("  init-defaults [--default-color 20] [--ef-color 10] [--af11-color 30] [--probe-port 52010] [--sbfd-port 52030] [--usid-prefix fd7e:7e00] [--full-prefix fd7e:7e0f] [--flex-prefixes fd7e:7e80]");
    println!("  sid-sync --usid-prefix <prefix> --full-prefix <prefix> --flex-prefixes <prefix[,prefix...]>");
    println!("  dscp-set --dscp <0..63> --color <0|10|20|30> [--allow-custom-color]");
    println!("  lpm-set --prefix <a.b.c.d/len> --color <0|10|20|30> [--rule-id <u32>] [--allow-custom-color]");
    println!("  lpm-del --prefix <a.b.c.d/len>");
    println!("  flow-set --dst <a.b.c.d> --proto <tcp|udp|icmp|u8> --dport <u16> --color <0|10|20|30> [--rule-id <u32>] [--allow-custom-color]");
    println!("  flow-del --dst <a.b.c.d> --proto <tcp|udp|icmp|u8> --dport <u16>");
    println!("  sync-flags");
    println!("  stats [--json | --prom] [--end-bpf-pin <path>]");
    println!(
        "  xdp-test-run --prog <pinned_prog> --mode <ipv6|encap|end> [--repeat 1000000] [--live]"
    );
}

pub fn run_ebpf_cli(raw: &[String]) -> Result<(), String> {
    if raw.is_empty() || raw[0] == "-h" || raw[0] == "--help" {
        usage();
        return Ok(());
    }
    let mut cmd_idx = 0;
    let pin_dir = if raw.first().map(|s| s.as_str()) == Some("--pin-dir") {
        cmd_idx = 2;
        raw.get(1).ok_or("missing value for --pin-dir")?.to_string()
    } else {
        DEFAULT_PIN_DIR.to_string()
    };
    let cmd = raw.get(cmd_idx).ok_or("missing subcommand")?.as_str();
    let rest = &raw[cmd_idx + 1..];

    match cmd {
        "sid-sync" => {
            check_unknown_flags(
                rest,
                &["--usid-prefix", "--full-prefix", "--flex-prefixes"],
                &[],
            )?;
            let usid_prefix =
                parse_sid_prefix(take_opt(rest, "--usid-prefix")?.ok_or("missing --usid-prefix")?)?;
            let full_prefix =
                parse_sid_prefix(take_opt(rest, "--full-prefix")?.ok_or("missing --full-prefix")?)?;
            let flex_prefixes = take_opt(rest, "--flex-prefixes")?
                .ok_or("missing --flex-prefixes")?
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(parse_sid_prefix)
                .collect::<Result<Vec<_>, _>>()?;
            if flex_prefixes.is_empty() {
                return Err("--flex-prefixes must contain at least one prefix".to_string());
            }
            let mut prefixes = vec![usid_prefix, full_prefix];
            prefixes.extend(flex_prefixes);
            let count = sync_sid_prefixes(&pin_dir, &prefixes)?;
            println!("ok: synchronized {count} SRv6 SID prefix blocks");
        }
        "init-defaults" => {
            check_unknown_flags(
                rest,
                &[
                    "--default-color",
                    "--ef-color",
                    "--af11-color",
                    "--probe-port",
                    "--sbfd-port",
                    "--usid-prefix",
                    "--full-prefix",
                    "--flex-prefixes",
                ],
                &[],
            )?;
            let def_c: u32 = take_opt(rest, "--default-color")?
                .unwrap_or("20")
                .parse()
                .map_err(|_| "bad default-color")?;
            let ef_c: u32 = take_opt(rest, "--ef-color")?
                .unwrap_or("10")
                .parse()
                .map_err(|_| "bad ef-color")?;
            let af11_c: u32 = take_opt(rest, "--af11-color")?
                .unwrap_or("30")
                .parse()
                .map_err(|_| "bad af11-color")?;
            let pport: u16 = take_opt(rest, "--probe-port")?
                .unwrap_or("52010")
                .parse()
                .map_err(|_| "bad probe-port")?;
            let sport: u16 = take_opt(rest, "--sbfd-port")?
                .unwrap_or("52030")
                .parse()
                .map_err(|_| "bad sbfd-port")?;
            let sid_prefixes_requested = rest.iter().any(|arg| {
                matches!(
                    arg.as_str(),
                    "--usid-prefix" | "--full-prefix" | "--flex-prefixes"
                )
            });
            let sid_prefix_flags_complete = take_opt(rest, "--usid-prefix")?.is_some()
                && take_opt(rest, "--full-prefix")?.is_some()
                && take_opt(rest, "--flex-prefixes")?.is_some();
            if sid_prefixes_requested && !sid_prefix_flags_complete {
                return Err(
                    "pass all three SID prefix flags together, or use sid-sync for SID-only updates"
                        .to_string(),
                );
            }
            for c in [def_c, ef_c, af11_c] {
                validate_allowed_color(c, false)?;
            }
            set_default_color(&pin_dir, def_c)?;
            set_probe_port(&pin_dir, pport)?;
            set_sbfd_port(&pin_dir, sport)?;
            set_dscp_color(&pin_dir, 46, ef_c)?;
            set_dscp_color(&pin_dir, 10, af11_c)?;
            let sid_status = if sid_prefixes_requested {
                let usid_prefix =
                    parse_sid_prefix(take_opt(rest, "--usid-prefix")?.unwrap_or("fd7e:7e00"))?;
                let full_prefix =
                    parse_sid_prefix(take_opt(rest, "--full-prefix")?.unwrap_or("fd7e:7e0f"))?;
                let flex_prefixes = take_opt(rest, "--flex-prefixes")?
                    .unwrap_or("fd7e:7e80")
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(parse_sid_prefix)
                    .collect::<Result<Vec<_>, _>>()?;
                let mut sid_prefixes = vec![usid_prefix, full_prefix];
                sid_prefixes.extend(flex_prefixes);
                format!(
                    "sid_prefixes={}",
                    sync_sid_prefixes(&pin_dir, &sid_prefixes)?
                )
            } else {
                "sid_prefixes=unchanged".to_string()
            };
            println!("ok: defaults set (default={def_c} ef={ef_c} af11={af11_c} probe_port={pport} sbfd_port={sport} {sid_status})");
        }
        "dscp-set" => {
            check_unknown_flags(rest, &["--dscp", "--color"], &["--allow-custom-color"])?;
            let dscp: u8 = take_opt(rest, "--dscp")?
                .ok_or("missing --dscp")?
                .parse()
                .map_err(|_| "bad dscp")?;
            let color: u32 = take_opt(rest, "--color")?
                .ok_or("missing --color")?
                .parse()
                .map_err(|_| "bad color")?;
            validate_allowed_color(color, rest.iter().any(|a| a == "--allow-custom-color"))?;
            set_dscp_color(&pin_dir, dscp, color)?;
            println!("ok: dscp {dscp} -> color {color}");
        }
        "lpm-set" => {
            check_unknown_flags(
                rest,
                &["--prefix", "--color", "--rule-id"],
                &["--allow-custom-color"],
            )?;
            let (ip, len) = parse_cidr(take_opt(rest, "--prefix")?.ok_or("missing --prefix")?)?;
            let color: u32 = take_opt(rest, "--color")?
                .ok_or("missing --color")?
                .parse()
                .map_err(|_| "bad color")?;
            validate_allowed_color(color, rest.iter().any(|a| a == "--allow-custom-color"))?;
            let rule_id: u32 = take_opt(rest, "--rule-id")?
                .unwrap_or("1")
                .parse()
                .map_err(|_| "bad rule-id")?;
            set_lpm_v4_rule(&pin_dir, ip, len, color, rule_id)?;
            sync_feature_flags(&pin_dir)?;
            println!("ok: lpm {ip}/{len} -> color {color} (rule_id={rule_id})");
        }
        "lpm-del" => {
            check_unknown_flags(rest, &["--prefix"], &[])?;
            let (ip, len) = parse_cidr(take_opt(rest, "--prefix")?.ok_or("missing --prefix")?)?;
            del_lpm_v4_rule(&pin_dir, ip, len)?;
            sync_feature_flags(&pin_dir)?;
            println!("ok: lpm {ip}/{len} deleted");
        }
        "flow-set" => {
            check_unknown_flags(
                rest,
                &["--dst", "--proto", "--dport", "--color", "--rule-id"],
                &["--allow-custom-color"],
            )?;
            let dst: Ipv4Addr = take_opt(rest, "--dst")?
                .ok_or("missing --dst")?
                .parse()
                .map_err(|_| "bad dst")?;
            let proto = parse_proto(take_opt(rest, "--proto")?.ok_or("missing --proto")?)?;
            let dport: u16 = take_opt(rest, "--dport")?
                .ok_or("missing --dport")?
                .parse()
                .map_err(|_| "bad dport")?;
            if dport == 0 || !matches!(proto, 6 | 17) {
                return Err("flow-set requires proto tcp|udp and dport 1..=65535".to_string());
            }
            let color: u32 = take_opt(rest, "--color")?
                .ok_or("missing --color")?
                .parse()
                .map_err(|_| "bad color")?;
            validate_allowed_color(color, rest.iter().any(|a| a == "--allow-custom-color"))?;
            let rule_id: u32 = take_opt(rest, "--rule-id")?
                .unwrap_or("1")
                .parse()
                .map_err(|_| "bad rule-id")?;
            set_flow_rule(&pin_dir, dst, proto, dport, color, rule_id)?;
            sync_feature_flags(&pin_dir)?;
            println!("ok: flow ({dst}, proto={proto}, dport={dport}) -> color {color}");
        }
        "flow-del" => {
            check_unknown_flags(rest, &["--dst", "--proto", "--dport"], &[])?;
            let dst: Ipv4Addr = take_opt(rest, "--dst")?
                .ok_or("missing --dst")?
                .parse()
                .map_err(|_| "bad dst")?;
            let proto = parse_proto(take_opt(rest, "--proto")?.ok_or("missing --proto")?)?;
            let dport: u16 = take_opt(rest, "--dport")?
                .ok_or("missing --dport")?
                .parse()
                .map_err(|_| "bad dport")?;
            del_flow_rule(&pin_dir, dst, proto, dport)?;
            sync_feature_flags(&pin_dir)?;
            println!("ok: flow ({dst}, proto={proto}, dport={dport}) deleted");
        }
        "sync-flags" => {
            check_unknown_flags(rest, &[], &[])?;
            let mask = sync_feature_flags(&pin_dir)?;
            println!("ok: config_map[3] known_empty_mask=0x{mask:x}");
        }
        "stats" => {
            check_unknown_flags(rest, &["--end-bpf-pin"], &["--json", "--prom"])?;
            let color_stats = read_color_stats(&pin_dir)?;
            let oif_stats = read_oif_stats(&pin_dir)?;
            let end_pin = take_opt(rest, "--end-bpf-pin")?.unwrap_or(DEFAULT_END_BPF_PIN);
            let end_bpf_stats = read_end_bpf_stats(end_pin).ok();
            let report = StatsReport {
                color_stats,
                oif_stats,
                end_bpf_stats,
            };
            if rest.iter().any(|a| a == "--prom") {
                print_prom(&report);
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            }
        }
        "xdp-test-run" => {
            check_unknown_flags(rest, &["--prog", "--mode", "--repeat"], &["--live"])?;
            let prog = take_opt(rest, "--prog")?.ok_or("missing --prog")?;
            let mode = take_opt(rest, "--mode")?.ok_or("missing --mode")?;
            let repeat: u32 = take_opt(rest, "--repeat")?
                .unwrap_or("1000000")
                .parse()
                .map_err(|_| "bad repeat")?;
            let live = rest.iter().any(|a| a == "--live");
            #[cfg(target_os = "linux")]
            if live {
                use std::os::unix::fs::MetadataExt;
                let self_ns = std::fs::metadata("/proc/self/ns/net")
                    .map_err(|e| format!("failed to stat /proc/self/ns/net: {e}"))?;
                let mut allowed = false;
                if let Ok(rd) = std::fs::read_dir("/run/netns") {
                    for ent in rd.flatten() {
                        let name = ent.file_name();
                        if name.to_string_lossy().starts_with("srv6-lab") {
                            if let Ok(m) = std::fs::metadata(ent.path()) {
                                if m.dev() == self_ns.dev() && m.ino() == self_ns.ino() {
                                    allowed = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if !allowed {
                    return Err(
                        "refusing xdp-test-run --live outside an isolated srv6-lab* netns"
                            .to_string(),
                    );
                }
            }
            let pkt = build_xdp_bench_packet(mode)?;
            let mut res = run_xdp_test_run_opts(prog, &pkt, repeat, live)?;
            if !live {
                verify_xdp_test_run_output(mode, repeat, res.retval, &res.data_out_head)?;
                res.data_out_verified = true;
            }
            println!(
                "{}",
                serde_json::to_string(&res).map_err(|e| e.to_string())?
            );
        }
        other => return Err(format!("unknown subcommand '{other}'")),
    }
    Ok(())
}
