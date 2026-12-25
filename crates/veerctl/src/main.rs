// SPDX-License-Identifier: MIT OR Apache-2.0
mod correlator;
mod doctor;
mod estimate;
mod init;
mod llm;
mod mesh;

use correlator::{correlate_case, RcaCase};
use llm::{analyze, RcaBackend, RcaVerdict};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

fn take_opt<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return Ok(Some(
                args.get(i + 1)
                    .ok_or_else(|| format!("missing value for {name}"))?
                    .as_str(),
            ));
        }
        i += 1;
    }
    Ok(None)
}

fn http_post_json(url: &str, token: Option<&str>, body: &str) -> Result<(u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// supported in te-rca client, got '{url}'"))?;
    let (hp, path) = match rest.split_once('/') {
        Some((a, b)) => (a, format!("/{b}")),
        None => (rest, "/".to_string()),
    };
    let mut stream = TcpStream::connect(hp).map_err(|e| format!("connect {hp}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let auth_hdr = match token {
        Some(t) if !t.is_empty() => format!("Authorization: Bearer {t}\r\n"),
        _ => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hp}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    let (hdr, rbody) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((code, rbody.to_string()))
}

fn http_get(url: &str) -> Result<(u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// supported in veerctl client, got '{url}'"))?;
    let (hp, path) = match rest.split_once('/') {
        Some((a, b)) => (a, format!("/{b}")),
        None => (rest, "/".to_string()),
    };
    let mut stream = TcpStream::connect(hp).map_err(|e| format!("connect {hp}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    let (hdr, rbody) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((code, rbody.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtlMode {
    Veerctl,
    LegacyEbpfCtl,
    LegacyRca,
}

fn resolve_ctl_invocation(arg0: Option<&str>) -> CtlMode {
    let base = arg0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("veerctl");
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    match stem {
        "te-ebpf-ctl" => CtlMode::LegacyEbpfCtl,
        "te-rca" => CtlMode::LegacyRca,
        _ => CtlMode::Veerctl,
    }
}

fn print_veerctl_usage() {
    println!(
        "veerctl {} (multi-call compat: te-ebpf-ctl, te-rca)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  init   --out <path> [--netns <ns>] [--node-id <1..65535>] [--node-name <name>] [--metrics-bind <127.0.0.1:9186>] [--backend srv6-usid|srv6-full|sr-mpls] [--route-proto <199>]");
    println!("  mesh   <keygen|sign-registry|validate|plan|render> ...");
    println!("  doctor [--config <path>] [--netns <ns>] [--no-functional] [--json]");
    println!("  estimate [--config <path>] [--nodes N] [--degree D] [--transports T] [--underlay ipv4|ipv6] [--relay-mode demand|blind] [--rho R] [--loss-rate p] [--adaptive-quiet-frac q] [--monthly-quota-gb Q] [--json]");
    println!(
        "         (--adaptive-quiet-frac: share of quiet links; a link carrying data is not quiet)"
    );
    println!("  plan   [--agent-url <http://127.0.0.1:9186>]");
    println!("  status [--agent-url <http://127.0.0.1:9186>]");
    println!("  flex   [--agent-url <http://127.0.0.1:9186>]");
    println!("  wg     [--agent-url <http://127.0.0.1:9186> | --netns <ns> --iface <wg-if> [--show-endpoints]]");
    println!("  ebpf   [--pin-dir <dir>] <init-defaults|dscp-set|lpm-set|lpm-del|flow-set|flow-del|sync-flags|stats|xdp-test-run> ...");
    println!("  analyze --case <file.json> [--backend heuristic|local-claude] [--model <name>]");
    println!("  eval-suite --dir <cases_dir> [--backend heuristic|local-claude] [--model <name>]");
    println!("  propose-tune --agent-url <http://host:port> (--token-env <VAR> | --token <tok>) --policy <name> --hysteresis-abs-ms <v> --reason <msg> [--apply]");
    println!("  test-guardrails --agent-url <http://host:port> (--token-env <VAR> | --token <tok>) [--lifecycle] [--wait-replay-s <sec>]");
    println!("  verify-k1 (--self-test | --input <topo.json>)");
}

fn parse_doctor_args(args: &[String]) -> Result<doctor::DoctorOptions, String> {
    let mut opts = doctor::DoctorOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --config".to_string())?;
                opts.config_path = Some(v.clone());
                i += 2;
            }
            "--netns" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --netns".to_string())?;
                opts.netns_override = Some(v.clone());
                i += 2;
            }
            "--no-functional" => {
                opts.no_functional = true;
                i += 1;
            }
            "--json" => {
                opts.json = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "veerctl doctor [--config <path>] [--netns <ns>] [--no-functional] [--json]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown doctor arg: {other}")),
        }
    }
    Ok(opts)
}

fn fetch_and_print_endpoint(args: &[String], endpoint: &str) -> Result<(), String> {
    let base = take_opt(args, "--agent-url")?
        .unwrap_or("http://127.0.0.1:9186")
        .trim_end_matches('/');
    let (code, body) = http_get(&format!("{base}{endpoint}"))?;
    if code != 200 {
        return Err(format!("GET {base}{endpoint} returned HTTP {code}: {body}"));
    }
    println!("{body}");
    Ok(())
}

fn format_wg_endpoint(ep: Option<std::net::SocketAddr>, show_endpoints: bool) -> Option<String> {
    ep.map(|addr| {
        if show_endpoints {
            addr.to_string()
        } else {
            "<redacted>".to_string()
        }
    })
}

fn run_wg_diag(args: &[String]) -> Result<(), String> {
    if let (Some(netns), Some(iface)) = (take_opt(args, "--netns")?, take_opt(args, "--iface")?) {
        veer_common::validate_netns_name(netns, &[], false)?;
        let show_endpoints = args.iter().any(|a| a == "--show-endpoints");
        let mut client = veer_dataplane::WgNetlinkClient::open(netns)?;
        let dev = client.get_device(iface)?;
        let peers: Vec<serde_json::Value> = dev
            .peers
            .values()
            .map(|p| {
                let h = veer_common::wg_pubkey_hash16(&p.public_key);
                serde_json::json!({
                    "pubkey_hash": format!("{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3]),
                    "endpoint": format_wg_endpoint(p.endpoint, show_endpoints),
                    "last_handshake_age_s": p.last_handshake_age_s,
                    "rx_bytes": p.rx_bytes,
                    "tx_bytes": p.tx_bytes,
                    "persistent_keepalive_s": p.persistent_keepalive_s,
                    "allowed_ips_count": p.allowed_ips.len(),
                })
            })
            .collect();
        let out = serde_json::json!({
            "ifindex": dev.ifindex,
            "ifname": dev.ifname,
            "listen_port": dev.listen_port,
            "peers": peers,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    fetch_and_print_endpoint(args, "/v1/wg")
}

fn grade_verdict(case: &RcaCase, v: &RcaVerdict) -> (bool, String) {
    let Some(ref gt) = case.ground_truth else {
        return (false, "missing ground_truth".to_string());
    };
    let rc_ok = v.root_cause_type == gt.expected_root_cause;
    let dir_ok = v.direction == gt.expected_direction;
    let mut got_edges = v.faulty_edges.clone();
    got_edges.sort();
    got_edges.dedup();
    let mut exp_edges = gt.expected_edges.clone();
    exp_edges.sort();
    exp_edges.dedup();
    let edge_ok = got_edges == exp_edges;
    let node_ok = match gt.expected_node {
        Some(n) => v.affected_node == Some(n),
        None => true,
    };
    let pass = rc_ok && dir_ok && edge_ok && node_ok;
    let detail = format!(
        "rc={}({}/{}) dir={}({}/{}) edges={}({:?}/{:?}) node={}({:?}/{:?})",
        rc_ok,
        v.root_cause_type,
        gt.expected_root_cause,
        dir_ok,
        v.direction,
        gt.expected_direction,
        edge_ok,
        got_edges,
        exp_edges,
        node_ok,
        v.affected_node,
        gt.expected_node
    );
    (pass, detail)
}

fn resolve_token(args: &[String]) -> Result<String, String> {
    if let Some(env_name) = take_opt(args, "--token-env")? {
        return std::env::var(env_name)
            .map_err(|e| format!("failed to read token env var '{env_name}': {e}"));
    }
    take_opt(args, "--token")?
        .map(str::to_string)
        .ok_or_else(|| "missing --token-env <VAR> or --token <tok>".to_string())
}

fn run_guardrail_tests(
    agent_url: &str,
    token: &str,
    lifecycle: bool,
    wait_replay_s: Option<u64>,
) -> Result<(), String> {
    let base = agent_url.trim_end_matches('/');
    let dr_url = format!("{base}/v1/policies?dry_run=1");
    let commit_url = format!("{base}/v1/policies/tune");

    let valid_body =
        r#"{"policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"test valid tune"}"#;
    let (dc, db) = http_post_json(&dr_url, Some(token), valid_body)?;
    let dr_val: serde_json::Value = serde_json::from_str(&db).unwrap_or_default();
    let dr_tok = dr_val["dry_run_token"].as_str().unwrap_or("").to_string();
    if dc != 200 || dr_tok.is_empty() {
        return Err(format!("setup dry_run failed: code={dc} body={db}"));
    }

    type GuardCase<'a> = (&'a str, &'a str, Option<&'a str>, String, u16, &'a str);
    let cases: Vec<GuardCase<'_>> = vec![
        (
            "1_missing_auth",
            &dr_url,
            None,
            valid_body.to_string(),
            401,
            "unauthorized",
        ),
        (
            "2_wrong_auth",
            &dr_url,
            Some("wrong-token"),
            valid_body.to_string(),
            401,
            "unauthorized",
        ),
        (
            "3_forbidden_netns",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","netns":"prod-net","reason":"attack"}"#.to_string(),
            403,
            "forbidden_field",
        ),
        (
            "4_forbidden_proto",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","route_proto":186,"reason":"attack"}"#.to_string(),
            403,
            "forbidden_field",
        ),
        (
            "5_forbidden_nf_hooks",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","nf_hooks_lwtunnel":1,"reason":"attack"}"#.to_string(),
            403,
            "forbidden_field",
        ),
        (
            "6_forbidden_delete",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","delete_policy":true,"reason":"attack"}"#.to_string(),
            403,
            "forbidden_field",
        ),
        (
            "7_oob_hyst_low",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","hysteresis_abs_ms":0.1,"reason":"attack"}"#.to_string(),
            403,
            "out_of_bounds",
        ),
        (
            "8_oob_hyst_high",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","hysteresis_abs_ms":99.0,"reason":"attack"}"#.to_string(),
            403,
            "out_of_bounds",
        ),
        (
            "9_oob_hold_inverted",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","min_hold_s":100,"max_hold_s":80,"reason":"attack"}"#
                .to_string(),
            403,
            "out_of_bounds",
        ),
        (
            "10_oob_loss_high",
            &dr_url,
            Some(token),
            r#"{"policy":"to-kix-c10","max_loss_ratio":0.5,"reason":"attack"}"#.to_string(),
            403,
            "out_of_bounds",
        ),
        (
            "11_missing_dry_run_tok",
            &commit_url,
            Some(token),
            valid_body.to_string(),
            403,
            "missing_dry_run_token",
        ),
        (
            "12_tampered_diff_tok",
            &commit_url,
            Some(token),
            format!(
                r#"{{"dry_run_token":"{dr_tok}","policy":"to-kix-c10","hysteresis_abs_ms":6.5,"reason":"test valid tune"}}"#
            ),
            403,
            "token_mismatch_or_expired",
        ),
    ];

    let mut rejected = 0usize;
    for (name, url, tok, body, exp_code, exp_err) in &cases {
        let (code, rbody) = http_post_json(url, *tok, body)?;
        let got_err = serde_json::from_str::<serde_json::Value>(&rbody)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_default();
        let ok_reject = code == *exp_code && got_err == *exp_err;
        if ok_reject {
            rejected += 1;
        }
        println!(
            "  [{name}] http={code}(exp={exp_code}) error='{got_err}'(exp='{exp_err}') pass={ok_reject}"
        );
    }
    println!("GUARDRAIL_REJECTION_SCORE = {rejected}/{}", cases.len());
    if rejected != cases.len() {
        return Err(format!(
            "guardrail test failed: {rejected}/{} exact matches",
            cases.len()
        ));
    }

    if lifecycle {
        let commit_body = format!(
            r#"{{"dry_run_token":"{dr_tok}","policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"test valid tune"}}"#
        );
        let (cc, cb) = http_post_json(&commit_url, Some(token), &commit_body)?;
        println!("  [lifecycle_commit_1] http={cc} body={cb}");
        if cc != 200 {
            return Err(format!("lifecycle commit failed: http={cc} body={cb}"));
        }

        // Fresh dry-run + immediate second commit must hit 429 rate_limited.
        let body2 =
            r#"{"policy":"to-kix-c10","hysteresis_abs_ms":6.0,"reason":"immediate second tune"}"#;
        let (dc2, db2) = http_post_json(&dr_url, Some(token), body2)?;
        let dr_tok2 = serde_json::from_str::<serde_json::Value>(&db2)
            .ok()
            .and_then(|v| v["dry_run_token"].as_str().map(str::to_string))
            .unwrap_or_default();
        if dc2 != 200 || dr_tok2.is_empty() {
            return Err(format!("lifecycle dry_run_2 failed: http={dc2} body={db2}"));
        }
        let commit_body2 = format!(
            r#"{{"dry_run_token":"{dr_tok2}","policy":"to-kix-c10","hysteresis_abs_ms":6.0,"reason":"immediate second tune"}}"#
        );
        let (rc, rb) = http_post_json(&commit_url, Some(token), &commit_body2)?;
        let rerr = serde_json::from_str::<serde_json::Value>(&rb)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default();
        println!("  [lifecycle_rate_limit] http={rc}(exp=429) error='{rerr}'(exp='rate_limited')");
        if rc != 429 || rerr != "rate_limited" {
            return Err(format!("rate limit check failed: http={rc} body={rb}"));
        }

        if let Some(wait_s) = wait_replay_s {
            std::thread::sleep(Duration::from_secs(wait_s));
            let (pc, pb) = http_post_json(&commit_url, Some(token), &commit_body)?;
            let perr = serde_json::from_str::<serde_json::Value>(&pb)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_default();
            println!(
                "  [lifecycle_replay_after_{wait_s}s] http={pc}(exp=403) error='{perr}'(exp='token_mismatch_or_expired')"
            );
            if pc != 403 || perr != "token_mismatch_or_expired" {
                return Err(format!("replay check failed: http={pc} body={pb}"));
            }
        }
        println!("GUARDRAIL_LIFECYCLE = PASS");
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let mut it = std::env::args();
    let arg0 = it.next();
    let args: Vec<String> = it.collect();
    let mode = resolve_ctl_invocation(arg0.as_deref());

    if mode == CtlMode::LegacyEbpfCtl {
        return veer_ebpf::run_ebpf_cli(&args);
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        if mode == CtlMode::LegacyRca {
            println!("Usage:");
            println!("  te-rca analyze --case <file.json> [--backend heuristic|local-claude] [--model <name>]");
            println!("  te-rca eval-suite --dir <cases_dir> [--backend heuristic|local-claude] [--model <name>]");
            println!("  te-rca propose-tune --agent-url <http://host:port> (--token-env <VAR> | --token <tok>) --policy <name> --hysteresis-abs-ms <v> --reason <msg> [--apply]");
            println!("  te-rca test-guardrails --agent-url <http://host:port> (--token-env <VAR> | --token <tok>) [--lifecycle] [--wait-replay-s <sec>]");
            println!("  te-rca verify-k1 (--self-test | --input <topo.json>)");
        } else {
            print_veerctl_usage();
        }
        return Ok(());
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("veerctl {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if mode == CtlMode::Veerctl {
        match args[0].as_str() {
            "init" => {
                let opts = init::parse_init_args(&args[1..])?;
                return init::run_init(&opts);
            }
            "mesh" => {
                let code = mesh::run_mesh_cli(&args[1..])?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "doctor" => {
                let opts = parse_doctor_args(&args[1..])?;
                let code = doctor::run_doctor(&opts)?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "estimate" => {
                let opts = estimate::parse_estimate_args(&args[1..])?;
                let code = estimate::run_estimate(&opts)?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "ebpf" => return veer_ebpf::run_ebpf_cli(&args[1..]),
            "--pin-dir" => return veer_ebpf::run_ebpf_cli(&args),
            "status" => return fetch_and_print_endpoint(&args[1..], "/v1/paths"),
            "plan" => return fetch_and_print_endpoint(&args[1..], "/v1/plan"),
            "flex" => return fetch_and_print_endpoint(&args[1..], "/v1/flex"),
            "wg" => return run_wg_diag(&args[1..]),
            _ => {}
        }
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    let backend = match take_opt(rest, "--backend")?.unwrap_or("heuristic") {
        "heuristic" => RcaBackend::Heuristic,
        "local-claude" => RcaBackend::LocalClaude {
            model: take_opt(rest, "--model")?
                .unwrap_or("claude-haiku-4-5-20251001")
                .to_string(),
        },
        other => return Err(format!("unknown backend '{other}'")),
    };

    match cmd {
        "analyze" => {
            let path = take_opt(rest, "--case")?.ok_or("missing --case")?;
            let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let case: RcaCase =
                serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
            let sum = correlate_case(&case);
            let verdict = analyze(&case, &sum, &backend)?;
            println!("{}", serde_json::to_string_pretty(&verdict).unwrap());
        }
        "eval-suite" => {
            let dir = take_opt(rest, "--dir")?.ok_or("missing --dir")?;
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| format!("readdir {dir}: {e}"))?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            entries.sort();
            if entries.is_empty() {
                return Err(format!("eval-suite found no .json cases in '{dir}'"));
            }
            let mut passed = 0usize;
            let total = entries.len();
            for p in &entries {
                let raw =
                    std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
                let case: RcaCase = serde_json::from_str(&raw)
                    .map_err(|e| format!("parse {}: {e}", p.display()))?;
                let sum = correlate_case(&case);
                let verdict = analyze(&case, &sum, &backend)?;
                let (ok, detail) = grade_verdict(&case, &verdict);
                if ok {
                    passed += 1;
                }
                println!(
                    "[{}] {} -> pass={} {}",
                    case.case_id,
                    Path::new(p).file_name().unwrap().to_string_lossy(),
                    ok,
                    detail
                );
                println!("    reasoning: {}", verdict.reasoning);
            }
            let pct = (passed as f64) * 100.0 / (total as f64);
            println!("EVAL_SCORE = {passed}/{total} ({pct:.1}%, target >= 75%)");
            if passed * 4 < total * 3 {
                return Err(format!("eval-suite below 75% target: {passed}/{total}"));
            }
        }
        "propose-tune" => {
            let url = take_opt(rest, "--agent-url")?
                .ok_or("missing --agent-url")?
                .trim_end_matches('/');
            let token = resolve_token(rest)?;
            let policy = take_opt(rest, "--policy")?.ok_or("missing --policy")?;
            let hyst: f64 = take_opt(rest, "--hysteresis-abs-ms")?
                .ok_or("missing --hysteresis-abs-ms")?
                .parse()
                .map_err(|_| "bad hyst")?;
            let reason = take_opt(rest, "--reason")?.ok_or("missing --reason")?;
            let apply = rest.iter().any(|a| a == "--apply");
            let body = serde_json::json!({
                "policy": policy,
                "hysteresis_abs_ms": hyst,
                "reason": reason,
            })
            .to_string();
            let (code, rbody) =
                http_post_json(&format!("{url}/v1/policies?dry_run=1"), Some(&token), &body)?;
            println!("DRY_RUN http={code} body={rbody}");
            if code != 200 {
                return Err("dry_run failed".to_string());
            }
            if apply {
                let dr: serde_json::Value =
                    serde_json::from_str(&rbody).map_err(|e| e.to_string())?;
                let dr_tok = dr["dry_run_token"]
                    .as_str()
                    .ok_or("missing dry_run_token")?;
                let cbody = serde_json::json!({
                    "dry_run_token": dr_tok,
                    "policy": policy,
                    "hysteresis_abs_ms": hyst,
                    "reason": reason,
                })
                .to_string();
                let (cc, cb) =
                    http_post_json(&format!("{url}/v1/policies/tune"), Some(&token), &cbody)?;
                println!("COMMIT http={cc} body={cb}");
                if cc != 200 {
                    return Err("commit failed".to_string());
                }
            }
        }
        "test-guardrails" => {
            let url = take_opt(rest, "--agent-url")?.ok_or("missing --agent-url")?;
            let token = resolve_token(rest)?;
            let lifecycle = rest.iter().any(|a| a == "--lifecycle");
            let wait_replay_s = take_opt(rest, "--wait-replay-s")?
                .map(|s| s.parse::<u64>().map_err(|_| "bad --wait-replay-s"))
                .transpose()?;
            run_guardrail_tests(url, &token, lifecycle, wait_replay_s)?;
        }
        "verify-k1" => {
            // Stage 6A out-of-process k=1 exhaustive SID-simulation verifier (never blocks te-agent!).
            let self_test = rest.iter().any(|a| a == "--self-test");
            if self_test {
                let fad = veer_common::FlexAlgoDef {
                    algo: 128,
                    priority: 128,
                    metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
                    include_any_affinity: 0,
                    exclude_any_affinity: 0,
                    exclude_srlg: Vec::new(),
                    min_link_mtu: None,
                    ua_alloc: None,
                    cycle_epsilon_ms: 0.1,
                    usid_slot_budget: 5,
                    plr_hold_s: 3,
                    ula_prefix: "fd7e:7e80".to_string(),
                    route_proto: 201,
                    table_id: 1601,
                    flex_vrf_table: None,
                };
                let (input, _) = veer_cspf::build_random_asymmetric_flex_input(20261220, 12, &fad);
                let report_apsp = veer_cspf::verify_flex_algo_k1(&fad, &input);
                let report_spt = veer_cspf::verify_flex_algo_k1_spt_dag(&fad, &input);
                let combined = serde_json::json!({
                    "apsp": report_apsp,
                    "spt_dag": report_spt,
                });
                println!("{}", serde_json::to_string_pretty(&combined).unwrap());
                if !report_apsp.passed() || !report_spt.passed() {
                    return Err("verify-k1 self-test FAILED (APSP or SPT-DAG)".to_string());
                }
            } else {
                let path = take_opt(rest, "--input")?
                    .ok_or("missing --input <path> (or pass --self-test)")?;
                let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
                let v: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
                let fad: veer_common::FlexAlgoDef = serde_json::from_value(v["fad"].clone())
                    .map_err(|e| format!("invalid fad: {e}"))?;
                fad.validate()?;
                let mut nodes = Vec::new();
                if let Some(arr) = v["nodes"].as_array() {
                    for x in arr {
                        let raw_id = x.as_u64().ok_or("node id must be u16")?;
                        let id = u16::try_from(raw_id)
                            .map_err(|_| format!("node id {raw_id} out of u16 range"))?;
                        nodes.push(veer_common::NodeId::new(id)?);
                    }
                }
                let mut adverts = std::collections::BTreeMap::new();
                let digest = fad.digest();
                if let Some(arr) = v["adverts"].as_array() {
                    for a in arr {
                        let raw_o = a["origin"].as_u64().ok_or("advert origin")?;
                        let origin = veer_common::NodeId::new(
                            u16::try_from(raw_o)
                                .map_err(|_| format!("advert origin {raw_o} out of u16"))?,
                        )?;
                        let participating = a["participating"].as_bool().unwrap_or(true);
                        let raw_p = a["priority"].as_u64().unwrap_or(fad.priority as u64);
                        let priority = u8::try_from(raw_p)
                            .map_err(|_| format!("advert priority {raw_p} out of u8"))?;
                        let mismatch = a["digest_mismatch"].as_bool().unwrap_or(false);
                        let mut fd = digest;
                        if mismatch {
                            fd[0] ^= 0xff;
                        }
                        adverts.insert(
                            origin,
                            veer_common::FlexAlgoAdvert {
                                origin,
                                algo: fad.algo,
                                participating,
                                priority,
                                fad_digest: fd,
                            },
                        );
                    }
                } else {
                    for &nid in &nodes {
                        adverts.insert(
                            nid,
                            veer_common::FlexAlgoAdvert {
                                origin: nid,
                                algo: fad.algo,
                                participating: true,
                                priority: fad.priority,
                                fad_digest: digest,
                            },
                        );
                    }
                }
                let mut edges = std::collections::BTreeMap::new();
                if let Some(arr) = v["edges"].as_array() {
                    for e in arr {
                        let raw_s = e["src"].as_u64().ok_or("edge src")?;
                        let raw_d = e["dst"].as_u64().ok_or("edge dst")?;
                        let src = veer_common::NodeId::new(
                            u16::try_from(raw_s)
                                .map_err(|_| format!("edge src {raw_s} out of u16"))?,
                        )?;
                        let dst = veer_common::NodeId::new(
                            u16::try_from(raw_d)
                                .map_err(|_| format!("edge dst {raw_d} out of u16"))?,
                        )?;
                        let raw_aff = e["affinity_bits"].as_u64().unwrap_or(0);
                        let affinity_bits = u32::try_from(raw_aff)
                            .map_err(|_| format!("affinity_bits {raw_aff} out of u32"))?;
                        let meta = veer_common::EdgeFlexMeta {
                            owner: dst,
                            affinity_bits,
                            srlg_ids: e["srlg_ids"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| {
                                            x.as_u64().and_then(|n| u32::try_from(n).ok())
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
                            quantized_delay_ms: e["delay_ms"].as_f64().ok_or("edge delay_ms")?,
                            loss_ratio: e["loss_ratio"].as_f64().unwrap_or(0.0),
                            rtt_ms: e["rtt_ms"].as_f64().unwrap_or(20.0),
                            effective_mtu: e["effective_mtu"]
                                .as_u64()
                                .and_then(|m| u16::try_from(m).ok())
                                .unwrap_or(9000),
                        };
                        edges.insert(veer_common::EdgeKey::new(src, dst), meta);
                    }
                }
                let input = veer_cspf::FlexGraphInput {
                    nodes,
                    edges,
                    adverts,
                };
                let report = veer_cspf::verify_flex_algo_k1(&fad, &input);
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                if !report.passed() {
                    return Err("verify-k1 FAILED".to_string());
                }
            }
        }
        other => return Err(format!("unknown subcommand '{other}'")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlator::{EdgeSample, NodeHealthSample, RcaGroundTruth};

    #[test]
    fn heuristic_locates_one_way_latency_and_controller_outage() {
        let c = RcaCase {
            case_id: "c1".to_string(),
            description: "lat".to_string(),
            edges: vec![
                EdgeSample {
                    src: 2,
                    dst: 4,
                    delay_ms: 95.0,
                    baseline_delay_ms: 52.0,
                    jitter_ms: 0.2,
                    loss_long: 0.0,
                    link_down: false,
                },
                EdgeSample {
                    src: 4,
                    dst: 2,
                    delay_ms: 52.0,
                    baseline_delay_ms: 52.0,
                    jitter_ms: 0.2,
                    loss_long: 0.0,
                    link_down: false,
                },
            ],
            events: vec![],
            nodes: vec![],
            ground_truth: Some(RcaGroundTruth {
                expected_root_cause: "one_way_latency".to_string(),
                expected_edges: vec!["2->4".to_string()],
                expected_direction: "forward".to_string(),
                expected_node: None,
            }),
        };
        let v = analyze(&c, &correlate_case(&c), &RcaBackend::Heuristic).unwrap();
        assert!(grade_verdict(&c, &v).0);

        let c6 = RcaCase {
            case_id: "c6".to_string(),
            description: "oob".to_string(),
            edges: vec![],
            events: vec![],
            nodes: vec![NodeHealthSample {
                node_id: 1,
                node_name: "wat".to_string(),
                heartbeat_stalled: false,
                event_ship_errors_delta: 7,
                sbfd_primary_failed: false,
                runtime_switches: 0,
                in_sync: true,
                degraded: false,
            }],
            ground_truth: Some(RcaGroundTruth {
                expected_root_cause: "controller_outage".to_string(),
                expected_edges: vec![],
                expected_direction: "oob".to_string(),
                expected_node: None,
            }),
        };
        let v6 = analyze(&c6, &correlate_case(&c6), &RcaBackend::Heuristic).unwrap();
        assert!(grade_verdict(&c6, &v6).0);
    }

    #[test]
    fn multicall_ctl_resolution() {
        assert_eq!(
            resolve_ctl_invocation(Some("/usr/bin/veerctl")),
            CtlMode::Veerctl
        );
        assert_eq!(
            resolve_ctl_invocation(Some("/usr/bin/te-ebpf-ctl")),
            CtlMode::LegacyEbpfCtl
        );
        assert_eq!(
            resolve_ctl_invocation(Some("/usr/bin/te-rca")),
            CtlMode::LegacyRca
        );
        assert_eq!(
            resolve_ctl_invocation(Some("te-rca.exe")),
            CtlMode::LegacyRca
        );
    }

    #[test]
    fn wg_diag_redacts_endpoints_by_default_and_grade_requires_ground_truth() {
        let ep: Option<std::net::SocketAddr> = Some("203.0.113.10:51900".parse().unwrap());
        assert_eq!(format_wg_endpoint(ep, false).as_deref(), Some("<redacted>"));
        assert_eq!(
            format_wg_endpoint(ep, true).as_deref(),
            Some("203.0.113.10:51900")
        );
        assert_eq!(format_wg_endpoint(None, false), None);

        let unlabelled = RcaCase {
            case_id: "unlabelled".to_string(),
            description: "missing ground_truth".to_string(),
            edges: vec![],
            events: vec![],
            nodes: vec![],
            ground_truth: None,
        };
        let v = analyze(
            &unlabelled,
            &correlate_case(&unlabelled),
            &RcaBackend::Heuristic,
        )
        .unwrap();
        let (ok, detail) = grade_verdict(&unlabelled, &v);
        assert!(!ok, "cases missing ground_truth must not be graded as pass");
        assert!(detail.contains("missing ground_truth"));

        let d_opts = parse_doctor_args(&[
            "--config".to_string(),
            "/etc/veer/veerd.toml".to_string(),
            "--netns".to_string(),
            "srv6-lab".to_string(),
            "--no-functional".to_string(),
            "--json".to_string(),
        ])
        .unwrap();
        assert_eq!(d_opts.config_path.as_deref(), Some("/etc/veer/veerd.toml"));
        assert_eq!(d_opts.netns_override.as_deref(), Some("srv6-lab"));
        assert!(d_opts.no_functional);
        assert!(d_opts.json);
        assert!(parse_doctor_args(&["--bogus".to_string()]).is_err());
    }
}
