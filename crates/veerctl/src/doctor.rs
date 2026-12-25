// SPDX-License-Identifier: MIT OR Apache-2.0
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(target_os = "linux")]
use veer_common::NatRole;
use veer_common::{AgentConfig, DataplaneKind};
use veer_dataplane::create_backend;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: &'static str,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub config_path: Option<String>,
    pub netns_override: Option<String>,
    pub no_functional: bool,
    pub json: bool,
}

pub fn summarize_checks(checks: &[DoctorCheck]) -> DoctorSummary {
    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;
    let mut skip = 0usize;
    for c in checks {
        match c.status {
            CheckStatus::Pass => pass += 1,
            CheckStatus::Warn => warn += 1,
            CheckStatus::Fail => fail += 1,
            CheckStatus::Skip => skip += 1,
        }
    }
    let exit_code = if fail > 0 {
        1
    } else if warn > 0 {
        2
    } else {
        0
    };
    DoctorSummary {
        pass,
        warn,
        fail,
        skip,
        exit_code,
    }
}

/// Parses a Linux kernel release string (e.g. `"6.12.15-amd64"`, `"7.0.14-34-pve"`) into `(major, minor)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_kernel_release(rel: &str) -> Option<(u32, u32)> {
    let mut parts = rel.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// Parses `CapEff:` hexadecimal bitmask from `/proc/self/status`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_cap_eff(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

/// Returns capability names required for full Veer operation missing from `cap_eff`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn missing_capabilities(cap_eff: u64) -> Vec<&'static str> {
    const CAPS: [(u32, &str); 5] = [
        (12, "CAP_NET_ADMIN"),
        (13, "CAP_NET_RAW"),
        (21, "CAP_SYS_ADMIN"),
        (38, "CAP_PERFMON"),
        (39, "CAP_BPF"),
    ];
    let mut missing = Vec::new();
    for (bit, name) in CAPS {
        if (cap_eff & (1u64 << bit)) == 0 {
            missing.push(name);
        }
    }
    missing
}

/// Parses `/etc/iproute2/rt_protos` (or `.d/*`) entries mapping numeric protocol IDs to names.
pub fn parse_rt_protos(raw: &str) -> BTreeMap<u8, String> {
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut it = trimmed.split_whitespace();
        let (Some(id_s), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        let parsed = if let Some(hex) = id_s.strip_prefix("0x").or_else(|| id_s.strip_prefix("0X"))
        {
            u8::from_str_radix(hex, 16).ok()
        } else {
            id_s.parse::<u8>().ok()
        };
        if let Some(id) = parsed {
            out.insert(id, name.to_string());
        }
    }
    out
}

/// Redacts non-loopback IP literals from socket address strings so doctor output is safe to share.
pub fn redact_bind_addr(raw: &str) -> String {
    if let Ok(sa) = raw.parse::<std::net::SocketAddr>() {
        if sa.ip().is_loopback() {
            return sa.to_string();
        }
        return format!("<redacted>:{}", sa.port());
    }
    "<redacted>".to_string()
}

pub fn run_doctor(opts: &DoctorOptions) -> Result<i32, String> {
    let report = collect_doctor_report(opts);
    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("veerctl doctor {}", report.version);
        for c in &report.checks {
            let tag = match c.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Skip => "SKIP",
            };
            println!("[{tag:4}] {:20} {}", c.id, c.detail);
            if let Some(ref rem) = c.remediation {
                println!("       hint: {rem}");
            }
        }
        println!(
            "Summary: {} pass, {} warn, {} fail, {} skip (exit={})",
            report.summary.pass,
            report.summary.warn,
            report.summary.fail,
            report.summary.skip,
            report.summary.exit_code
        );
    }
    Ok(report.summary.exit_code)
}

pub fn collect_doctor_report(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::with_capacity(17);

    // 1. Kernel version
    checks.push(check_kernel_version());

    // 2. Process capabilities
    let (cap_check, cap_eff) = check_capabilities();
    checks.push(cap_check);
    let has_cap = |bit: u32| cap_eff.is_some_and(|c| (c & (1u64 << bit)) != 0);

    // 3. nf_hooks_lwtunnel
    checks.push(check_nf_hooks());

    // 4. Optional config validation (native AgentConfig parsing, zero secrets logged)
    let (cfg_check, loaded_cfg) = check_config(opts.config_path.as_deref());
    checks.push(cfg_check);

    // 5. Netns identity & physical-NIC heuristic
    let target_ns = opts
        .netns_override
        .clone()
        .or_else(|| loaded_cfg.as_ref().map(|c| c.probe.netns.clone()));
    let (ns_check, ns_handle) =
        check_netns_identity(target_ns.as_deref(), loaded_cfg.as_ref(), has_cap(21));
    checks.push(ns_check);

    // 6. Netns sysctls
    checks.push(check_netns_sysctls(ns_handle.as_ref(), loaded_cfg.as_ref()));

    // 7. Anonymous-netns functional dataplane probes
    let check_mpls = loaded_cfg.as_ref().is_some_and(|c| {
        c.default_backend == DataplaneKind::SrMpls
            || c.policies
                .iter()
                .any(|p| p.backend == Some(DataplaneKind::SrMpls))
    });
    checks.push(check_functional_dataplane(
        opts.no_functional,
        has_cap(12) && has_cap(21),
        check_mpls,
    ));

    // 8. WireGuard Generic Netlink family
    checks.push(check_wireguard_genl(loaded_cfg.as_ref()));

    // 9. eBPF / TCX readiness
    checks.push(check_ebpf_tcx(
        opts.no_functional,
        has_cap(12) && has_cap(21) && has_cap(39),
    ));

    // 10. Read-only conflict detection (rt_protos, existing routes/rules, tailscale0, ports)
    checks.push(check_conflicts_readonly(
        ns_handle.as_ref(),
        loaded_cfg.as_ref(),
    ));

    // 11. MTU overhead accounting
    checks.push(check_mtu_overhead(ns_handle.as_ref(), loaded_cfg.as_ref()));

    // 12. Pinned eBPF map ABI check
    checks.push(check_pinned_bpf_abi(loaded_cfg.as_ref()));

    // 13. Multi-transport adjacency config & live netns checks (v0.4.0)
    checks.push(check_multi_transport(
        ns_handle.as_ref(),
        loaded_cfg.as_ref(),
    ));

    // 14. Scale headroom, flood DB capacities, FD budget, and live hop diameter (v0.5.0)
    checks.push(check_scale_headroom(loaded_cfg.as_ref()));

    // 15. 16-bit NEXT-C-SID partition compliance (F1, v0.6.0)
    checks.push(check_sid_partition(loaded_cfg.as_ref()));

    // 16. Route B L2 overlay MTU accounting (F6, v0.6.0)
    checks.push(check_l2_mtu(ns_handle.as_ref(), loaded_cfg.as_ref()));

    // 17. Native veer-pqk/1 hybrid post-quantum WireGuard PSK rotation readiness (v0.7.0 PR 5)
    checks.push(check_wg_pq_psk(ns_handle.as_ref(), loaded_cfg.as_ref()));

    // 18. Route C L2 E-Line pseudowire config, pinned ABI, TCX attach, MTU, sr0 MAC & AC hygiene (v0.7.0 PR 9)
    checks.push(check_l2_services(ns_handle.as_ref(), loaded_cfg.as_ref()));

    let summary = summarize_checks(&checks);
    DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        summary,
        checks,
    }
}

fn check_kernel_version() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return DoctorCheck {
                id: "kernel_version",
                name: "Linux kernel version",
                status: CheckStatus::Fail,
                detail: format!("uname(2) failed: {}", std::io::Error::last_os_error()),
                remediation: None,
            };
        }
        let rel = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        match parse_kernel_release(&rel) {
            Some((maj, min)) if maj > 6 || (maj == 6 && min >= 12) => {
                let note = if maj >= 7 { " (Linux 7.0+ series)" } else { "" };
                DoctorCheck {
                    id: "kernel_version",
                    name: "Linux kernel version",
                    status: CheckStatus::Pass,
                    detail: format!("kernel {rel} >= 6.12{note}"),
                    remediation: None,
                }
            }
            Some((maj, min)) => DoctorCheck {
                id: "kernel_version",
                name: "Linux kernel version",
                status: CheckStatus::Fail,
                detail: format!("kernel {rel} ({maj}.{min}) is below required 6.12 LTS"),
                remediation: Some(
                    "Upgrade to Linux 6.12+ (Debian 13, Ubuntu 24.04 HWE / 26.04, Fedora 41+, Rocky 10, Arch)".to_string(),
                ),
            },
            None => DoctorCheck {
                id: "kernel_version",
                name: "Linux kernel version",
                status: CheckStatus::Warn,
                detail: format!("could not parse kernel release '{rel}'"),
                remediation: None,
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        DoctorCheck {
            id: "kernel_version",
            name: "Linux kernel version",
            status: CheckStatus::Skip,
            detail: format!(
                "non-Linux host ({}); Linux 6.12+ required for dataplane",
                std::env::consts::OS
            ),
            remediation: None,
        }
    }
}

fn check_capabilities() -> (DoctorCheck, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/self/status") else {
            return (
                DoctorCheck {
                    id: "capabilities",
                    name: "Process capabilities",
                    status: CheckStatus::Warn,
                    detail: "could not read /proc/self/status".to_string(),
                    remediation: None,
                },
                None,
            );
        };
        let Some(eff) = parse_cap_eff(&raw) else {
            return (
                DoctorCheck {
                    id: "capabilities",
                    name: "Process capabilities",
                    status: CheckStatus::Warn,
                    detail: "CapEff line not found in /proc/self/status".to_string(),
                    remediation: None,
                },
                None,
            );
        };
        let miss = missing_capabilities(eff);
        if miss.is_empty() {
            (
                DoctorCheck {
                    id: "capabilities",
                    name: "Process capabilities",
                    status: CheckStatus::Pass,
                    detail: format!("CapEff=0x{eff:016x} (all required NET/SYS/BPF caps present)"),
                    remediation: None,
                },
                Some(eff),
            )
        } else {
            (
                DoctorCheck {
                    id: "capabilities",
                    name: "Process capabilities",
                    status: CheckStatus::Warn,
                    detail: format!(
                        "CapEff=0x{eff:016x}; missing [{}]; privileged netns/functional/eBPF probes will degrade or skip",
                        miss.join(", ")
                    ),
                    remediation: Some("Re-run with sudo or grant required ambient capabilities".to_string()),
                },
                Some(eff),
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        (
            DoctorCheck {
                id: "capabilities",
                name: "Process capabilities",
                status: CheckStatus::Skip,
                detail: "Linux /proc/self/status CapEff check skipped on non-Linux host"
                    .to_string(),
                remediation: None,
            },
            None,
        )
    }
}

fn check_nf_hooks() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let p = "/proc/sys/net/netfilter/nf_hooks_lwtunnel";
        match std::fs::read_to_string(p) {
            Ok(raw) => {
                let t = raw.trim();
                if t == "0" {
                    DoctorCheck {
                        id: "nf_hooks_lwtunnel",
                        name: "Netfilter lwtunnel hook guardrail",
                        status: CheckStatus::Pass,
                        detail: "net.netfilter.nf_hooks_lwtunnel = 0".to_string(),
                        remediation: None,
                    }
                } else {
                    DoctorCheck {
                        id: "nf_hooks_lwtunnel",
                        name: "Netfilter lwtunnel hook guardrail",
                        status: CheckStatus::Fail,
                        detail: format!(
                            "net.netfilter.nf_hooks_lwtunnel = {t} (must be 0; once enabled to 1, Linux cannot reset it to 0 without reboot)"
                        ),
                        remediation: Some(
                            "Remove nf_hooks_lwtunnel=1 from /etc/sysctl.d/* and reboot before running veerd".to_string(),
                        ),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => DoctorCheck {
                id: "nf_hooks_lwtunnel",
                name: "Netfilter lwtunnel hook guardrail",
                status: CheckStatus::Warn,
                detail: "sysctl not present (nf_conntrack/netfilter not loaded yet; veerd guardrail skips missing file)".to_string(),
                remediation: Some(
                    "Keep net.netfilter.nf_hooks_lwtunnel=0 if netfilter/nf_conntrack is loaded later".to_string(),
                ),
            },
            Err(e) => DoctorCheck {
                id: "nf_hooks_lwtunnel",
                name: "Netfilter lwtunnel hook guardrail",
                status: CheckStatus::Warn,
                detail: format!("could not read {p}: {e}"),
                remediation: None,
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        DoctorCheck {
            id: "nf_hooks_lwtunnel",
            name: "Netfilter lwtunnel hook guardrail",
            status: CheckStatus::Skip,
            detail: "Linux sysctl check skipped on non-Linux host".to_string(),
            remediation: None,
        }
    }
}

fn check_config(config_path: Option<&str>) -> (DoctorCheck, Option<AgentConfig>) {
    let Some(path_str) = config_path else {
        return (
            DoctorCheck {
                id: "config_validation",
                name: "Config schema validation",
                status: CheckStatus::Skip,
                detail: "no --config path provided".to_string(),
                remediation: None,
            },
            None,
        );
    };
    let path = Path::new(path_str);
    match AgentConfig::from_file(path) {
        Ok(cfg) => {
            #[cfg(unix)]
            let perm_warn = {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(path)
                    .ok()
                    .filter(|m| (m.mode() & 0o077) != 0)
                    .map(|m| {
                        format!(
                            "file mode {:04o} is group/world readable (recommend 0600)",
                            m.mode() & 0o7777
                        )
                    })
            };
            #[cfg(not(unix))]
            let perm_warn: Option<String> = None;

            let summary = format!(
                "valid AgentConfig: node={}({}) netns={} backend={} proto={} adjs={} policies={} flex_algos={} metrics_bind={}",
                cfg.probe.node_id,
                cfg.probe.node_name,
                cfg.probe.netns,
                cfg.default_backend.as_str(),
                cfg.route_proto,
                cfg.probe.adjacencies.len(),
                cfg.policies.len(),
                cfg.flex_algos.len(),
                redact_bind_addr(&cfg.probe.metrics_bind),
            );
            let mut warns: Vec<String> = Vec::new();
            let mut rems: Vec<String> = Vec::new();
            if let Some(pw) = perm_warn {
                warns.push(pw);
                rems.push(format!("chmod 600 {path_str}"));
            }
            let has_sbfd = cfg.policies.iter().any(|p| {
                p.objective == veer_common::ObjectiveKind::DisjointPair
                    && p.fast_probe_dst.is_some()
            });
            if has_sbfd {
                if !cfg.manage_fwmark_rules {
                    warns.push(
                        "S-BFD fast_probe_dst configured while manage_fwmark_rules = false (S-BFD sessions will not start)"
                            .to_string(),
                    );
                    rems.push("Set manage_fwmark_rules = true to enable Color 30 S-BFD probe rules (500..=798)".to_string());
                }
                if cfg.fast_probe_reflector_ip.is_none() {
                    warns.push(
                        "S-BFD fast_probe_dst configured without fast_probe_reflector_ip (reflector binds 0.0.0.0; set explicit overlay IP for reliable reciprocal return-path matching)"
                            .to_string(),
                    );
                    rems.push("Set fast_probe_reflector_ip to this node's VRF overlay IP (matching peer fast_probe_dst)".to_string());
                }
                let sbfd_tbls = veer_common::scale::count_sbfd_rule_tables(&cfg);
                if sbfd_tbls > veer_common::scale::MAX_SBFD_RULE_SLOTS {
                    warns.push(format!(
                        "S-BFD probe tables ({sbfd_tbls}) exceed rule band 500..=798 ({} slots); excess sessions will be skipped",
                        veer_common::scale::MAX_SBFD_RULE_SLOTS
                    ));
                    rems.push("Keep distinct S-BFD primary/backup probe tables <= 299".to_string());
                }
            }
            let hint = if has_sbfd {
                "; HINT: configure reciprocal Color 30 policies on both endpoints with fast_probe_src inside peer dst_prefix for disjoint S-BFD return-path reflection"
            } else {
                ""
            };
            if !warns.is_empty() {
                (
                    DoctorCheck {
                        id: "config_validation",
                        name: "Config schema validation",
                        status: CheckStatus::Warn,
                        detail: format!("{summary}; WARN: {}{hint}", warns.join("; ")),
                        remediation: (!rems.is_empty()).then(|| rems.join("; ")),
                    },
                    Some(cfg),
                )
            } else {
                (
                    DoctorCheck {
                        id: "config_validation",
                        name: "Config schema validation",
                        status: CheckStatus::Pass,
                        detail: format!("{summary}{hint}"),
                        remediation: None,
                    },
                    Some(cfg),
                )
            }
        }
        Err(e) => (
            DoctorCheck {
                id: "config_validation",
                name: "Config schema validation",
                status: CheckStatus::Fail,
                detail: format!("config '{path_str}' invalid: {e}"),
                remediation: Some(
                    "Fix validation error or generate a starter file via `veerctl init`"
                        .to_string(),
                ),
            },
            None,
        ),
    }
}

fn check_netns_identity(
    target_ns: Option<&str>,
    cfg: Option<&AgentConfig>,
    has_sys_admin: bool,
) -> (DoctorCheck, Option<veer_common::NetnsHandle>) {
    let Some(ns) = target_ns else {
        return (
            DoctorCheck {
                id: "netns_identity",
                name: "Target netns identity",
                status: CheckStatus::Skip,
                detail: "no --netns or --config provided".to_string(),
                remediation: None,
            },
            None,
        );
    };
    let custom: &[String] = cfg
        .map(|c| c.allowed_custom_netns.as_slice())
        .unwrap_or(&[]);
    if let Err(e) = veer_common::validate_netns_name(ns, custom, cfg.is_some()) {
        return (
            DoctorCheck {
                id: "netns_identity",
                name: "Target netns identity",
                status: CheckStatus::Fail,
                detail: e,
                remediation: Some("Use an isolated netns (srv6-lab*, te<digits>, or list in allowed_custom_netns)".to_string()),
            },
            None,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = has_sys_admin;
        (
            DoctorCheck {
                id: "netns_identity",
                name: "Target netns identity",
                status: CheckStatus::Skip,
                detail: format!("name '{ns}' valid; kernel nsfs identity check requires Linux"),
                remediation: None,
            },
            None,
        )
    }
    #[cfg(target_os = "linux")]
    {
        let init_readable = veer_common::netns::stat_proc_netns(Some(1)).is_ok();
        match veer_common::NetnsHandle::open_checked(ns) {
            Ok(handle) => {
                let id = handle.identity().unwrap();
                let mut phys_ifaces: Vec<String> = Vec::new();
                if has_sys_admin {
                    // Inspect interfaces via RTM_GETLINK inside the target netns (not host /sys/class/net,
                    // which belongs to the host mount namespace even after setns(CLONE_NEWNET)!).
                    if let Ok(mut prog) =
                        veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(
                            handle.clone(),
                            199,
                        )
                    {
                        if let Ok(links) = prog.list_all_links() {
                            for (name, _, _, is_virtual) in links {
                                if !is_virtual {
                                    phys_ifaces.push(name);
                                }
                            }
                        }
                    }
                }
                let init_note = if init_readable {
                    "distinct from /proc/1/ns/net & /proc/self/ns/net"
                } else {
                    "distinct from /proc/self/ns/net (/proc/1/ns/net unreadable without root)"
                };
                if !phys_ifaces.is_empty() {
                    (
                        DoctorCheck {
                            id: "netns_identity",
                            name: "Target netns identity",
                            status: CheckStatus::Warn,
                            detail: format!(
                                "netns '{ns}' verified nsfs (dev={}, ino={}, {init_note}); heuristic WARN: non-virtual NICs in netns: {:?}",
                                id.dev, id.ino, phys_ifaces
                            ),
                            remediation: Some(
                                "Verify this netns is dedicated to Veer and does not hold host production NICs".to_string(),
                            ),
                        },
                        Some(handle),
                    )
                } else {
                    (
                        DoctorCheck {
                            id: "netns_identity",
                            name: "Target netns identity",
                            status: CheckStatus::Pass,
                            detail: format!(
                                "netns '{ns}' verified nsfs (dev={}, ino={}, {init_note})",
                                id.dev, id.ino
                            ),
                            remediation: None,
                        },
                        Some(handle),
                    )
                }
            }
            Err(e) => {
                let status = if !has_sys_admin && e.contains("Permission denied") {
                    CheckStatus::Skip
                } else {
                    CheckStatus::Fail
                };
                (
                    DoctorCheck {
                        id: "netns_identity",
                        name: "Target netns identity",
                        status,
                        detail: e,
                        remediation: Some(format!(
                            "Create isolated netns with `sudo ip netns add {ns}`"
                        )),
                    },
                    None,
                )
            }
        }
    }
}

fn check_netns_sysctls(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ns_handle, cfg);
        DoctorCheck {
            id: "netns_sysctls",
            name: "Netns forwarding & SRv6 sysctls",
            status: CheckStatus::Skip,
            detail: "Linux netns sysctl check skipped on non-Linux host".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Some(ns) = ns_handle else {
            return DoctorCheck {
                id: "netns_sysctls",
                name: "Netns forwarding & SRv6 sysctls",
                status: CheckStatus::Skip,
                detail: "no verified target netns open".to_string(),
                remediation: None,
            };
        };
        let adj_ifaces: Vec<String> = cfg
            .map(|c| {
                let mut v = Vec::new();
                for a in &c.probe.adjacencies {
                    for tx in a.resolved_transports() {
                        if !v.contains(&tx.iface) {
                            v.push(tx.iface);
                        }
                    }
                }
                v
            })
            .unwrap_or_default();
        let need_mpls = cfg.is_some_and(|c| {
            c.default_backend == DataplaneKind::SrMpls
                || c.policies
                    .iter()
                    .any(|p| p.backend == Some(DataplaneKind::SrMpls))
        });
        let res = ns.run(move || -> Result<(Vec<String>, Vec<String>), String> {
            let read_s = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string());
            let mut fails = Vec::new();
            let mut warns = Vec::new();

            if read_s("/proc/sys/net/ipv6/conf/all/forwarding").as_deref() != Some("1") {
                fails.push("net.ipv6.conf.all.forwarding != 1".to_string());
            }
            if read_s("/proc/sys/net/ipv6/conf/all/seg6_enabled").as_deref() != Some("1") {
                fails.push("net.ipv6.conf.all.seg6_enabled != 1".to_string());
            }
            if read_s("/proc/sys/net/ipv4/ip_forward").as_deref() != Some("1") {
                fails.push("net.ipv4.ip_forward != 1".to_string());
            }
            if read_s("/proc/sys/net/ipv4/conf/all/rp_filter").as_deref() == Some("1") {
                warns.push("net.ipv4.conf.all.rp_filter=1 (strict RPF breaks asymmetric return paths; recommend 0 or 2)".to_string());
            }
            if read_s("/proc/sys/net/vrf/strict_mode").as_deref() != Some("1") {
                warns.push("net.vrf.strict_mode != 1 (required for SRv6 End.DT4/End.DT46 vrftable)".to_string());
            }
            for ifn in &adj_ifaces {
                let path = format!("/proc/sys/net/ipv6/conf/{ifn}/seg6_enabled");
                if read_s(&path).as_deref() != Some("1") {
                    fails.push(format!("net.ipv6.conf.{ifn}.seg6_enabled != 1"));
                }
                let rpf_path = format!("/proc/sys/net/ipv4/conf/{ifn}/rp_filter");
                if read_s(&rpf_path).as_deref() == Some("1") {
                    warns.push(format!(
                        "net.ipv4.conf.{ifn}.rp_filter=1 (strict RPF breaks asymmetric return paths; recommend 0 or 2)"
                    ));
                }
            }
            if need_mpls {
                match read_s("/proc/sys/net/mpls/platform_labels")
                    .and_then(|v| v.parse::<u32>().ok())
                {
                    Some(v) if v >= 100_000 => {}
                    other => fails.push(format!(
                        "net.mpls.platform_labels={other:?} (must be >= 100000 for sr-mpls)"
                    )),
                }
            }
            Ok((fails, warns))
        });
        match res {
            Ok((fails, warns)) if !fails.is_empty() => {
                let mut all = fails;
                all.extend(warns);
                DoctorCheck {
                    id: "netns_sysctls",
                    name: "Netns forwarding & SRv6 sysctls",
                    status: CheckStatus::Fail,
                    detail: format!(
                        "missing/invalid sysctls in '{}': {}",
                        ns.name(),
                        all.join("; ")
                    ),
                    remediation: Some(format!(
                        "Enable forwarding/seg6_enabled inside `ip netns exec {} sysctl -w ...`",
                        ns.name()
                    )),
                }
            }
            Ok((_, warns)) if !warns.is_empty() => DoctorCheck {
                id: "netns_sysctls",
                name: "Netns forwarding & SRv6 sysctls",
                status: CheckStatus::Warn,
                detail: format!("warnings in '{}': {}", ns.name(), warns.join("; ")),
                remediation: None,
            },
            Ok(_) => DoctorCheck {
                id: "netns_sysctls",
                name: "Netns forwarding & SRv6 sysctls",
                status: CheckStatus::Pass,
                detail: format!(
                    "all forwarding, seg6_enabled, rp_filter, and VRF sysctls nominal in '{}'",
                    ns.name()
                ),
                remediation: None,
            },
            Err(e) => DoctorCheck {
                id: "netns_sysctls",
                name: "Netns forwarding & SRv6 sysctls",
                status: CheckStatus::Skip,
                detail: format!("could not inspect netns sysctls: {e}"),
                remediation: None,
            },
        }
    }
}

fn check_functional_dataplane(
    no_functional: bool,
    has_privs: bool,
    check_mpls: bool,
) -> DoctorCheck {
    if no_functional {
        return DoctorCheck {
            id: "functional_dataplane",
            name: "Anonymous-netns SRv6/VRF/nexthop probes",
            status: CheckStatus::Skip,
            detail: "skipped by --no-functional".to_string(),
            remediation: None,
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (has_privs, check_mpls);
        DoctorCheck {
            id: "functional_dataplane",
            name: "Anonymous-netns SRv6/VRF/nexthop probes",
            status: CheckStatus::Skip,
            detail: "anonymous-netns functional probes require Linux".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        if !has_privs {
            return DoctorCheck {
                id: "functional_dataplane",
                name: "Anonymous-netns SRv6/VRF/nexthop probes",
                status: CheckStatus::Skip,
                detail:
                    "skipped (requires CAP_SYS_ADMIN + CAP_NET_ADMIN for unshare(CLONE_NEWNET))"
                        .to_string(),
                remediation: Some(
                    "Re-run with sudo to execute live anonymous-netns kernel feature probes"
                        .to_string(),
                ),
            };
        }
        let mut preload_notes = Vec::new();
        for m in ["vrf", "mpls_router", "mpls_iptunnel"] {
            if !Path::new(&format!("/sys/module/{m}")).exists() {
                preload_notes.push(m);
            }
        }
        match veer_dataplane::probe_kernel_features_in_anon_netns(check_mpls) {
            Ok(p) => {
                let mut fails = Vec::new();
                let mut ok_list = Vec::new();
                let mut record = |label: &str, r: &Result<(), String>| match r {
                    Ok(()) => ok_list.push(label.to_string()),
                    Err(e) => fails.push(format!("{label}: {e}")),
                };
                record("dummy_sr0", &p.dummy_sr0);
                record("seg6local_next_csid", &p.seg6local_next_csid);
                record("vrf_end_dt4", &p.vrf_end_dt4);
                record("seg6_encap_red", &p.seg6_encap_red);
                record("nexthop_v6", &p.nexthop_v6);
                record("resilient_nh_group", &p.resilient_nh_group);
                if let Some(ref mr) = p.mpls_iptunnel {
                    record("mpls_iptunnel", mr);
                }
                let mod_note = if preload_notes.is_empty() {
                    String::new()
                } else {
                    format!(" (modules absent prior to probe: {:?})", preload_notes)
                };
                if fails.is_empty() {
                    DoctorCheck {
                        id: "functional_dataplane",
                        name: "Anonymous-netns SRv6/VRF/nexthop probes",
                        status: CheckStatus::Pass,
                        detail: format!(
                            "all probes passed in ephemeral anon netns: [{}]{mod_note}",
                            ok_list.join(", ")
                        ),
                        remediation: None,
                    }
                } else {
                    DoctorCheck {
                        id: "functional_dataplane",
                        name: "Anonymous-netns SRv6/VRF/nexthop probes",
                        status: CheckStatus::Fail,
                        detail: format!(
                            "passed=[{}] failed=[{}]{mod_note}",
                            ok_list.join(", "),
                            fails.join("; ")
                        ),
                        remediation: Some(
                            "Ensure kernel has CONFIG_IPV6_SEG6_LWTUNNEL, CONFIG_NET_VRF, and nexthop support enabled".to_string(),
                        ),
                    }
                }
            }
            Err(e) => DoctorCheck {
                id: "functional_dataplane",
                name: "Anonymous-netns SRv6/VRF/nexthop probes",
                status: CheckStatus::Skip,
                detail: format!("anonymous-netns probe unavailable: {e}"),
                remediation: None,
            },
        }
    }
}

fn check_wireguard_genl(cfg: Option<&AgentConfig>) -> DoctorCheck {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        DoctorCheck {
            id: "wireguard_genl",
            name: "WireGuard Generic Netlink family",
            status: CheckStatus::Skip,
            detail: "WireGuard genl probe requires Linux".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let nat_needed = cfg.is_some_and(|c| c.nat_role != NatRole::Disabled);
        match veer_dataplane::WgNetlinkClient::probe_family() {
            Ok(fid) => DoctorCheck {
                id: "wireguard_genl",
                name: "WireGuard Generic Netlink family",
                status: CheckStatus::Pass,
                detail: format!("kernel 'wireguard' genl family available (id={fid})"),
                remediation: None,
            },
            Err(e) => DoctorCheck {
                id: "wireguard_genl",
                name: "WireGuard Generic Netlink family",
                status: if nat_needed {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Warn
                },
                detail: format!("'wireguard' genl family unavailable: {e}"),
                remediation: Some("Load wireguard kernel module (`modprobe wireguard`) if using WireGuard underlay or NAT traversal".to_string()),
            },
        }
    }
}

fn check_ebpf_tcx(no_functional: bool, has_privs: bool) -> DoctorCheck {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (no_functional, has_privs);
        DoctorCheck {
            id: "ebpf_tcx",
            name: "eBPF / TCX kernel readiness",
            status: CheckStatus::Skip,
            detail: "eBPF/TCX probe requires Linux".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
        let bpffs_ok = std::ffi::CString::new("/sys/fs/bpf")
            .ok()
            .is_some_and(|cs| {
                let mut st: libc::statfs = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::statfs(cs.as_ptr(), &mut st) == 0 && (st.f_type as i64) == BPF_FS_MAGIC
                }
            });
        let btf_ok = Path::new("/sys/kernel/btf/vmlinux").exists();
        let unpriv = std::fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let env_summary =
            format!("bpffs={bpffs_ok} btf={btf_ok} unprivileged_bpf_disabled={unpriv}");

        if no_functional || !has_privs {
            return DoctorCheck {
                id: "ebpf_tcx",
                name: "eBPF / TCX kernel readiness",
                status: if bpffs_ok && btf_ok {
                    CheckStatus::Skip
                } else {
                    CheckStatus::Warn
                },
                detail: format!("{env_summary}; live BPF_PROG_LOAD/TCX probe skipped (needs CAP_BPF+CAP_NET_ADMIN+CAP_SYS_ADMIN and no --no-functional)"),
                remediation: None,
            };
        }

        match veer_ebpf::probe_ebpf_tcx_in_anon_netns() {
            Ok(rep) if rep.prog_load_ok && rep.tcx_link_ok => DoctorCheck {
                id: "ebpf_tcx",
                name: "eBPF / TCX kernel readiness",
                status: if bpffs_ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                },
                detail: format!("{env_summary}; BPF_PROG_LOAD(SCHED_CLS)=ok BPF_TCX_INGRESS=ok"),
                remediation: if bpffs_ok {
                    None
                } else {
                    Some("Mount bpffs (`mount -t bpf bpffs /sys/fs/bpf`) before pinning Stage 3 maps".to_string())
                },
            },
            Ok(rep) => DoctorCheck {
                id: "ebpf_tcx",
                name: "eBPF / TCX kernel readiness",
                status: CheckStatus::Warn,
                detail: format!(
                    "{env_summary}; prog_load_ok={} ({:?}) tcx_link_ok={} ({:?})",
                    rep.prog_load_ok, rep.prog_load_err, rep.tcx_link_ok, rep.tcx_link_err
                ),
                remediation: Some(
                    "TCX link attachment requires Linux 6.6+ with CONFIG_NET_XGRESS".to_string(),
                ),
            },
            Err(e) => DoctorCheck {
                id: "ebpf_tcx",
                name: "eBPF / TCX kernel readiness",
                status: CheckStatus::Skip,
                detail: format!("{env_summary}; live probe unavailable: {e}"),
                remediation: None,
            },
        }
    }
}

/// Returns true if an IPv4 policy rule priority falls in Veer's managed bands:
/// S-BFD probe fwmark rules (`500..=798`) and Color/client fwmark rules (`800..=901`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn is_veer_v4_rule_pref(pref: u32) -> bool {
    (500..=798).contains(&pref) || (800..=901).contains(&pref)
}

/// Returns true if an IPv6 policy rule priority falls in Veer's managed bands:
/// SID block main rules (`100..=101`) and Flex-Algo rules (`110..=237` for algos `128..=255`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn is_veer_v6_rule_pref(pref: u32) -> bool {
    (100..=101).contains(&pref) || (110..=237).contains(&pref)
}

/// Identifies well-known external routing tables that commonly collide on Linux hosts.
pub fn well_known_external_table_name(table_id: u32) -> Option<&'static str> {
    match table_id {
        52 => Some("tailscale"),
        253 => Some("default"),
        254 => Some("main"),
        255 => Some("local"),
        51820 => Some("wg-quick"),
        _ => None,
    }
}

fn check_conflicts_readonly(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let mut notes = Vec::new();
    let mut warns = Vec::new();

    // 1. Check /usr/share/iproute2/rt_protos* (modern iproute2 6.x) and /etc/iproute2/rt_protos*.
    let mut proto_names: BTreeMap<u8, String> = BTreeMap::new();
    for base in ["/usr/share/iproute2", "/etc/iproute2"] {
        if let Ok(raw) = std::fs::read_to_string(format!("{base}/rt_protos")) {
            proto_names.extend(parse_rt_protos(&raw));
        }
        if let Ok(rd) = std::fs::read_dir(format!("{base}/rt_protos.d")) {
            for ent in rd.flatten() {
                if let Ok(raw) = std::fs::read_to_string(ent.path()) {
                    proto_names.extend(parse_rt_protos(&raw));
                }
            }
        }
    }
    let mut check_protos = vec![cfg.map(|c| c.route_proto).unwrap_or(199)];
    if let Some(c) = cfg {
        for fa in &c.flex_algos {
            if !check_protos.contains(&fa.route_proto) {
                check_protos.push(fa.route_proto);
            }
        }
        // Check configured policy/probe/flex tables against common host tables (e.g. 51820 wg-quick).
        let mut cfg_tables = Vec::new();
        for p in &c.policies {
            cfg_tables.push(p.table_id);
            if let Some(pt) = p.primary_probe_table {
                cfg_tables.push(pt);
            }
            if let Some(bt) = p.backup_probe_table {
                cfg_tables.push(bt);
            }
        }
        for fa in &c.flex_algos {
            cfg_tables.push(fa.table_id);
        }
        for tid in cfg_tables {
            if let Some(ext) = well_known_external_table_name(tid) {
                warns.push(format!(
                    "configured table_id {tid} collides with well-known external table '{ext}'"
                ));
            }
        }
    }
    for &p in &check_protos {
        if let Some(name) = proto_names.get(&p) {
            warns.push(format!(
                "route_proto {p} is already named '{name}' in iproute2 rt_protos"
            ));
        }
    }

    // 2. Host root-netns underlay coexistence & sysctl awareness (strictly read-only).
    if Path::new("/sys/class/net/tailscale0").exists() {
        notes.push("host tailscale0 detected (isolated netns keeps Veer separate)".to_string());
    }
    if Path::new("/sys/class/net/docker0").exists() {
        notes.push(
            "host docker0 detected (note: Docker FORWARD DROP applies in root netns)".to_string(),
        );
    }
    if Path::new("/run/systemd/netif/state").exists() {
        notes.push("host systemd-networkd active (ManageForeignRoutes=no recommended if sharing host tables)".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(rp) = std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter") {
            if rp.trim() == "1" {
                notes.push("host ipv4.conf.all.rp_filter=1 (strict RPF can drop asymmetric underlay return traffic on multi-homed hosts)".to_string());
            }
        }
        let fwd6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
            .ok()
            .map(|s| s.trim().to_string());
        let ra6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/default/accept_ra")
            .ok()
            .map(|s| s.trim().to_string());
        if fwd6.as_deref() == Some("1") && ra6.as_deref() == Some("1") {
            notes.push("host ipv6 forwarding=1 with accept_ra=1 (use accept_ra=2 on RA-provisioned cloud VPSes)".to_string());
        }
    }

    // 3. Non-destructive TCP bindability check for metrics_bind if config provided.
    if let Some(c) = cfg {
        if let Ok(sa) = c.probe.metrics_bind.parse::<std::net::SocketAddr>() {
            match std::net::TcpListener::bind(sa) {
                Ok(_) => notes.push(format!(
                    "metrics_bind {} available",
                    redact_bind_addr(&c.probe.metrics_bind)
                )),
                Err(e) => warns.push(format!(
                    "metrics_bind {} busy/unavailable ({e})",
                    redact_bind_addr(&c.probe.metrics_bind)
                )),
            }
        }
    }

    // 4. Inside verified netns: inspect existing proto-owned routes and foreign rules across all
    // Veer priority bands (v4: 500..=798 S-BFD & 800..=901 Color; v6: 100..=101 SID & 110..=237 Flex).
    #[cfg(target_os = "linux")]
    if let Some(ns) = ns_handle {
        let route_proto = cfg.map(|c| c.route_proto).unwrap_or(199);
        if let Ok(mut prog) =
            veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(ns.clone(), route_proto)
        {
            if let Ok(v4) = prog.dump_managed_v4_routes() {
                if !v4.is_empty() {
                    notes.push(format!(
                        "{} existing proto {} v4 routes in '{}'",
                        v4.len(),
                        route_proto,
                        ns.name()
                    ));
                }
            }
            if let Ok(rules) = prog.dump_rules(veer_dataplane::AF_INET_NL, None) {
                let foreign: Vec<u32> = rules
                    .iter()
                    .filter_map(|r| {
                        let pref = r.priority?;
                        if is_veer_v4_rule_pref(pref) && !check_protos.contains(&r.proto) {
                            Some(pref)
                        } else {
                            None
                        }
                    })
                    .collect();
                if !foreign.is_empty() {
                    warns.push(format!(
                        "foreign IPv4 policy rules occupy Veer pref bands (500..=798, 800..=901) in '{}': {:?}",
                        ns.name(),
                        foreign
                    ));
                }
            }
            if let Ok(rules6) = prog.dump_rules(veer_dataplane::AF_INET6_NL, None) {
                let foreign6: Vec<u32> = rules6
                    .iter()
                    .filter_map(|r| {
                        let pref = r.priority?;
                        if is_veer_v6_rule_pref(pref) && !check_protos.contains(&r.proto) {
                            Some(pref)
                        } else {
                            None
                        }
                    })
                    .collect();
                if !foreign6.is_empty() {
                    warns.push(format!(
                        "foreign IPv6 policy rules occupy Veer pref bands (100..=101, 110..=237) in '{}': {:?}",
                        ns.name(),
                        foreign6
                    ));
                }
            }
            if let Ok(links) = prog.list_all_links() {
                if links.iter().any(|(n, _, _, _)| n == "tailscale0") {
                    warns.push(format!(
                        "tailscale0 exists inside target netns '{}'",
                        ns.name()
                    ));
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ns_handle;

    if !warns.is_empty() {
        let mut all = warns;
        all.extend(notes);
        DoctorCheck {
            id: "conflicts_readonly",
            name: "Read-only conflict detection",
            status: CheckStatus::Warn,
            detail: all.join("; "),
            remediation: Some("Verify no conflicting routing daemon or active veerd instance owns the same route_proto/ports".to_string()),
        }
    } else {
        let detail = if notes.is_empty() {
            format!(
                "no rt_protos/rule/port conflicts detected for proto {:?}",
                check_protos
            )
        } else {
            notes.join("; ")
        };
        DoctorCheck {
            id: "conflicts_readonly",
            name: "Read-only conflict detection",
            status: CheckStatus::Pass,
            detail,
            remediation: None,
        }
    }
}

fn check_mtu_overhead(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let Some(c) = cfg else {
        return DoctorCheck {
            id: "mtu_overhead",
            name: "Underlay MTU & encap overhead",
            status: CheckStatus::Skip,
            detail: "no --config provided".to_string(),
            remediation: None,
        };
    };
    if c.probe.adjacencies.is_empty() {
        return DoctorCheck {
            id: "mtu_overhead",
            name: "Underlay MTU & encap overhead",
            status: CheckStatus::Skip,
            detail: "config has no adjacencies".to_string(),
            remediation: None,
        };
    }

    let backend = create_backend(c.default_backend);
    let worst_oh = backend.real_overhead(backend.max_hops());
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut iface_mtus: BTreeMap<String, u32> = BTreeMap::new();
    #[cfg(target_os = "linux")]
    if let Some(ns) = ns_handle {
        if let Ok(mut prog) = veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(
            ns.clone(),
            c.route_proto,
        ) {
            if let Ok(links) = prog.list_all_links() {
                for (name, _, mtu, _) in links {
                    iface_mtus.insert(name, mtu);
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ns_handle;

    let mut warns = Vec::new();
    let mut min_inner = u16::MAX;
    let mut max_base_mtu = 0u16;
    let mut total_checked = 0usize;
    for adj in &c.probe.adjacencies {
        for tx in adj.resolved_transports() {
            total_checked += 1;
            let eff_base = if let Some(&real_mtu) = iface_mtus.get(&tx.iface) {
                if real_mtu < tx.configured_mtu as u32 {
                    warns.push(format!(
                        "iface '{}' real MTU {} < configured_mtu {}",
                        tx.iface, real_mtu, tx.configured_mtu
                    ));
                }
                u16::try_from(real_mtu)
                    .unwrap_or(u16::MAX)
                    .min(tx.configured_mtu)
            } else {
                tx.configured_mtu
            };
            max_base_mtu = max_base_mtu.max(eff_base);
            let inner = eff_base.saturating_sub(worst_oh);
            if inner < min_inner {
                min_inner = inner;
            }
            if inner < 1280 {
                warns.push(format!(
                    "iface '{}' worst-case inner MTU {} B < 1280 B (base={}, {} max-hop overhead={} B)",
                    tx.iface,
                    inner,
                    eff_base,
                    c.default_backend.as_str(),
                    worst_oh
                ));
            }
        }
    }
    // F3 + F4: Check per-policy hard min_path_mtu and IPv6 minimum inner MTU (< 1280 B).
    for pol in &c.policies {
        let pol_kind = pol.backend.unwrap_or(c.default_backend);
        let pol_bk = create_backend(pol_kind);
        let pol_worst_oh = pol_bk.real_overhead(pol_bk.max_hops());
        if min_inner != u16::MAX {
            let pol_min_inner = max_base_mtu.saturating_sub(pol_worst_oh);
            if pol.backend.is_some() && pol_min_inner < 1280 {
                warns.push(format!(
                    "policy '{}' ({}) inner MTU {} B < 1280 B IPv6 minimum (max local underlay={} B, worst overhead={} B)",
                    pol.name,
                    pol_kind.as_str(),
                    pol_min_inner,
                    max_base_mtu,
                    pol_worst_oh
                ));
            }
        }
        if let Some(min_path_mtu) = pol.min_path_mtu {
            // Align with daemon `required_underlay_mtu_for_policy` (`real_overhead(max_hops)`).
            let req_underlay = min_path_mtu.saturating_add(pol_worst_oh);
            if max_base_mtu < req_underlay {
                warns.push(format!(
                    "policy '{}' min_path_mtu={} B requires underlay MTU >= {} B ({} max-hop overhead={} B), exceeding max local adjacency MTU {} B",
                    pol.name,
                    min_path_mtu,
                    req_underlay,
                    pol_kind.as_str(),
                    pol_worst_oh,
                    max_base_mtu
                ));
            }
        }
    }
    // F3: Warn when Flex-Algo sets min_link_mtu (v0.5.0 origins fail closed on FAD digest mismatch).
    let flex_mtu_algos: Vec<(u8, u16)> = c
        .flex_algos
        .iter()
        .filter_map(|fa| fa.min_link_mtu.map(|m| (fa.algo, m)))
        .collect();
    if !flex_mtu_algos.is_empty() {
        let live_flex = http_get_loopback_fast(&c.probe.metrics_bind, "/v1/flex")
            .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok());
        let live_graph_nodes = http_get_loopback_fast(&c.probe.metrics_bind, "/v1/graph")
            .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
            .and_then(|v| {
                let arr = v.get("edges")?.as_array()?;
                let mut ns = std::collections::BTreeSet::new();
                for e in arr {
                    if let Some(s) = e.get("src").and_then(|x| x.as_u64()) {
                        ns.insert(s);
                    }
                    if let Some(d) = e.get("dst").and_then(|x| x.as_u64()) {
                        ns.insert(d);
                    }
                }
                Some(ns.len())
            });
        for (algo, min_link_mtu) in flex_mtu_algos {
            let live_all_agree = live_flex.as_ref().and_then(|v| {
                let entry = v
                    .as_array()?
                    .iter()
                    .find(|x| x.get("algo").and_then(|a| a.as_u64()) == Some(algo as u64))?;
                let participating = entry
                    .get("participating")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false);
                let n_part = entry
                    .get("participants")
                    .and_then(|p| p.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                let graph_n = live_graph_nodes.unwrap_or(n_part);
                Some(participating && n_part >= graph_n && n_part >= 2)
            });
            if live_all_agree != Some(true) {
                warns.push(format!(
                    "flex_algo {algo} sets min_link_mtu={min_link_mtu} B (non-v0.6 origins see a FAD digest mismatch and fail closed; ensure every participant runs v0.6+)"
                ));
            }
        }
    }
    if !warns.is_empty() {
        DoctorCheck {
            id: "mtu_overhead",
            name: "Underlay MTU & encap overhead",
            status: CheckStatus::Warn,
            detail: warns.join("; "),
            remediation: Some(
                "Align configured_mtu with interface MTU or prefer srv6-usid (40 B fixed overhead)"
                    .to_string(),
            ),
        }
    } else {
        DoctorCheck {
            id: "mtu_overhead",
            name: "Underlay MTU & encap overhead",
            status: CheckStatus::Pass,
            detail: format!(
                "{} adjacencies ({total_checked} transport(s)) checked ({} worst-case overhead={} B, min inner MTU={} B)",
                c.probe.adjacencies.len(),
                c.default_backend.as_str(),
                worst_oh,
                min_inner
            ),
            remediation: None,
        }
    }
}

fn check_pinned_bpf_abi(cfg: Option<&AgentConfig>) -> DoctorCheck {
    let Some(c) = cfg else {
        return DoctorCheck {
            id: "pinned_bpf_abi",
            name: "Pinned eBPF map ABI",
            status: CheckStatus::Skip,
            detail: "no --config provided".to_string(),
            remediation: None,
        };
    };
    if c.ebpf_pin_dir.is_none() && c.end_bpf_pin_path.is_none() {
        return DoctorCheck {
            id: "pinned_bpf_abi",
            name: "Pinned eBPF map ABI",
            status: CheckStatus::Skip,
            detail: "no ebpf_pin_dir or end_bpf_pin_path configured".to_string(),
            remediation: None,
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        DoctorCheck {
            id: "pinned_bpf_abi",
            name: "Pinned eBPF map ABI",
            status: CheckStatus::Skip,
            detail: "pinned BPF map ABI verification requires Linux".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let results = veer_ebpf::verify_pinned_maps_abi(
            c.ebpf_pin_dir.as_deref(),
            c.end_bpf_pin_path.as_deref(),
        );
        let mut errs = Vec::new();
        let mut ok_cnt = 0usize;
        for (p, r) in &results {
            match r {
                Ok(_) => ok_cnt += 1,
                Err(e) => errs.push(format!("{p}: {e}")),
            }
        }
        if errs.is_empty() {
            DoctorCheck {
                id: "pinned_bpf_abi",
                name: "Pinned eBPF map ABI",
                status: CheckStatus::Pass,
                detail: format!(
                    "{ok_cnt}/{} pinned BPF maps matched expected ABI",
                    results.len()
                ),
                remediation: None,
            }
        } else {
            DoctorCheck {
                id: "pinned_bpf_abi",
                name: "Pinned eBPF map ABI",
                status: CheckStatus::Fail,
                detail: format!("{ok_cnt}/{} ok; errors: {}", results.len(), errs.join("; ")),
                remediation: Some(
                    "Verify Stage 3 eBPF maps are pinned or reload matching .bpf.o objects"
                        .to_string(),
                ),
            }
        }
    }
}

/// Detects nftables / firewalld IPv6 reverse-path filter expressions (`fib saddr ... oif`
/// drop/reject or `xt match "rpfilter"`) inside `ip6` or `inet` tables (ignoring `table ip`
/// IPv4-only tables) that drop asymmetric dual-stack SRv6 return packets.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn detect_nft_ipv6_rpfilter(ruleset: &str) -> bool {
    let mut in_v6_table = true;
    for line in ruleset.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        if let Some(rest) = trimmed.strip_prefix("table ") {
            in_v6_table = rest.starts_with("ip6 ") || rest.starts_with("inet ");
        }
        if !in_v6_table {
            continue;
        }
        let is_fib_rpf = trimmed.contains("fib")
            && trimmed.contains("saddr")
            && trimmed.contains("oif")
            && (trimmed.contains("drop") || trimmed.contains("reject"));
        let is_xt_rpf = trimmed.contains("rpfilter")
            && (trimmed.contains("drop") || trimmed.contains("reject"));
        if is_fib_rpf || is_xt_rpf {
            return true;
        }
    }
    false
}

/// Returns true iff `allowed_ips` contains an IPv6 CIDR covering `block/block_len` (e.g. `::/0` or `fd7e:7e00::/32`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn allowed_ips_covers_v6_block(
    allowed_ips: &[(std::net::IpAddr, u8)],
    block: std::net::Ipv6Addr,
    block_len: u8,
) -> bool {
    let target = u128::from(block);
    for &(ip, plen) in allowed_ips {
        let std::net::IpAddr::V6(v6) = ip else {
            continue;
        };
        if plen > block_len {
            continue;
        }
        if plen == 0 {
            return true;
        }
        let mask = !0u128 << (128 - plen);
        if (u128::from(v6) & mask) == (target & mask) {
            return true;
        }
    }
    false
}

/// Checks whether an observed WireGuard endpoint address family matches the configured `underlay` tag,
/// treating IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) as IPv4.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn endpoint_matches_underlay(
    ep: std::net::SocketAddr,
    underlay: veer_common::UnderlayFamily,
) -> bool {
    let is_v4 = match ep.ip() {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    };
    match underlay {
        veer_common::UnderlayFamily::Unknown => true,
        veer_common::UnderlayFamily::Ipv4 => is_v4,
        veer_common::UnderlayFamily::Ipv6 => !is_v4,
    }
}

fn check_multi_transport(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let Some(c) = cfg else {
        return DoctorCheck {
            id: "multi_transport_config",
            name: "Multi-transport adjacency config",
            status: CheckStatus::Skip,
            detail: "no valid config loaded".to_string(),
            remediation: None,
        };
    };
    let multi_adjs: Vec<_> = c
        .probe
        .adjacencies
        .iter()
        .filter(|a| a.has_extra_transports())
        .collect();
    if multi_adjs.is_empty() {
        return DoctorCheck {
            id: "multi_transport_config",
            name: "Multi-transport adjacency config",
            status: CheckStatus::Pass,
            detail: "single-transport (primary-only) topology; legacy v0.3 mode".to_string(),
            remediation: None,
        };
    }
    let mut warnings = Vec::new();
    let total_tx: usize = multi_adjs
        .iter()
        .map(|a| a.resolved_transports().len())
        .sum();
    let has_mixed_mpls = c.default_backend == DataplaneKind::SrMpls
        || c.policies
            .iter()
            .any(|p| p.backend == Some(DataplaneKind::SrMpls));
    if has_mixed_mpls {
        warnings.push(
            "sr-mpls policies always use primary mpls_neighbors in v0.4.0 (only srv6-usid/srv6-full steer across extra transports)"
                .to_string(),
        );
    }
    for adj in &multi_adjs {
        let resolved = adj.resolved_transports();
        if !c.flex_algos.is_empty()
            && adj.transport_mode != veer_common::TransportMode::PrimaryOnly
            && resolved.iter().any(|t| t.remote_addr6.is_none())
        {
            warnings.push(format!(
                "peer {} enables flex_algos with transport_mode={} but lacks remote_addr6 on >=1 transport (End.X requires ULA/GUA remote_addr6)",
                adj.peer_id,
                adj.transport_mode.as_str()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(ns) = ns_handle {
        // 1) Check nftables inside target netns for IPv6 rpfilter rules that break asymmetric dual-stack.
        if let Ok(out) = ns.run(|| {
            std::process::Command::new("nft")
                .args(["list", "ruleset"])
                .output()
                .map_err(|e| e.to_string())
        }) {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if detect_nft_ipv6_rpfilter(&text) {
                    warnings.push(
                        "nftables IPv6 rpfilter rule (fib saddr ... oif drop) detected in netns; asymmetric dual-stack return traffic will be dropped"
                            .to_string(),
                    );
                }
            }
        }
        // 2) Cross-check WireGuard AllowedIPs (uSID, full, Flex ULA blocks) & endpoint family vs underlay tag.
        if let Ok(mut wg) = veer_dataplane::WgNetlinkClient::open_with_handle(ns) {
            let mut required_blocks: Vec<(&str, std::net::Ipv6Addr, u8)> = Vec::new();
            if let Ok((b, l)) = veer_dataplane::format_v6_block_32(&c.usid_prefix) {
                required_blocks.push(("usid", b, l));
            }
            if let Ok((b, l)) = veer_dataplane::format_v6_block_32(&c.full_prefix) {
                required_blocks.push(("full", b, l));
            }
            for fa in &c.flex_algos {
                if let Ok((b, l)) = veer_dataplane::format_v6_block_32(&fa.ula_prefix) {
                    required_blocks.push(("flex", b, l));
                }
            }
            for adj in &multi_adjs {
                for tx in adj.resolved_transports() {
                    let want_pk = tx
                        .wg_public_key
                        .as_deref()
                        .and_then(|s| veer_common::parse_wg_key_32(s).ok());
                    if let Ok(dev) = wg.get_device(&tx.iface) {
                        for (pk, peer) in &dev.peers {
                            if let Some(ref wpk) = want_pk {
                                if pk != wpk {
                                    continue;
                                }
                            }
                            if let Some(ep) = peer.endpoint {
                                if !endpoint_matches_underlay(ep, tx.underlay) {
                                    warnings.push(format!(
                                        "peer {} transport {} ('{}') declares underlay={} but live WG endpoint family mismatches",
                                        adj.peer_id,
                                        tx.id,
                                        tx.iface,
                                        tx.underlay.as_str()
                                    ));
                                }
                            }
                            for &(label, blk, blen) in &required_blocks {
                                if !allowed_ips_covers_v6_block(&peer.allowed_ips, blk, blen) {
                                    warnings.push(format!(
                                        "peer {} transport {} ('{}') WG AllowedIPs does not cover {label} SRv6 block {blk}/{blen} (recommend ::/0)",
                                        adj.peer_id, tx.id, tx.iface
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ns_handle;

    if warnings.is_empty() {
        DoctorCheck {
            id: "multi_transport_config",
            name: "Multi-transport adjacency config",
            status: CheckStatus::Pass,
            detail: format!(
                "{} multi-transport adjacency(ies) ({total_tx} total transports) validated",
                multi_adjs.len()
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "multi_transport_config",
            name: "Multi-transport adjacency config",
            status: CheckStatus::Warn,
            detail: warnings.join("; "),
            remediation: Some(
                "Disable IPv6 rpfilter inside target netns, ensure WG AllowedIPs covers ::/0 (or SRv6 uSID block), align underlay tags with WG endpoint families, and add remote_addr6 when using Flex-Algo"
                    .to_string(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_running_veerd_nofile_limit() -> Option<usize> {
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        let Ok(comm) = std::fs::read_to_string(&comm_path) else {
            continue;
        };
        let comm = comm.trim();
        if comm != "veerd" && comm != "te-agent" {
            continue;
        }
        let limits_path = entry.path().join("limits");
        if let Ok(raw) = std::fs::read_to_string(&limits_path) {
            if let Some(limit) = parse_proc_nofile_soft_limit(&raw) {
                return Some(limit);
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn detect_running_veerd_nofile_limit() -> Option<usize> {
    None
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_proc_nofile_soft_limit(raw: &str) -> Option<usize> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let tok = rest.split_whitespace().next()?;
            if tok == "unlimited" {
                return Some(1_048_576);
            }
            return tok.parse::<usize>().ok();
        }
    }
    None
}

fn http_get_loopback_fast(bind: &str, path: &str) -> Option<String> {
    let sa: std::net::SocketAddr = bind.parse().ok()?;
    if !sa.ip().is_loopback() {
        return None;
    }
    let timeout = std::time::Duration::from_millis(500);
    let mut stream = std::net::TcpStream::connect_timeout(&sa, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {bind}\r\nConnection: close\r\n\r\n");
    std::io::Write::write_all(&mut stream, req.as_bytes()).ok()?;
    let mut resp = String::new();
    std::io::Read::read_to_string(&mut stream, &mut resp).ok()?;
    let (hdr, body) = resp.split_once("\r\n\r\n")?;
    let code: u16 = hdr
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    if code == 200 {
        Some(body.to_string())
    } else {
        None
    }
}

/// Largest mesh for which `L16` runs BFS from every node.
const L16_APSP_MAX_NODES: usize = 1024;

struct LiveGraphCheck {
    /// `L9` policy warnings, judged from the local headend.
    warns: Vec<String>,
    local_ecc: usize,
    /// `None` above `L16_APSP_MAX_NODES`.
    diameter: Option<usize>,
}

/// Longest shortest path over all reachable ordered pairs of a directed graph.
fn all_pairs_diameter(adj: &BTreeMap<u16, Vec<u16>>) -> Option<usize> {
    let ids: BTreeSet<u16> = adj
        .iter()
        .flat_map(|(src, dsts)| std::iter::once(*src).chain(dsts.iter().copied()))
        .collect();
    if ids.len() > L16_APSP_MAX_NODES {
        return None;
    }
    let index: BTreeMap<u16, u16> = ids.iter().copied().zip(0u16..).collect();
    let mut dense: Vec<Vec<u16>> = vec![Vec::new(); ids.len()];
    for (src, dsts) in adj {
        dense[usize::from(index[src])] = dsts.iter().map(|d| index[d]).collect();
    }
    let mut dist = vec![u16::MAX; ids.len()];
    let mut queue: Vec<u16> = Vec::with_capacity(ids.len());
    let mut max = 0u16;
    for start in 0..ids.len() as u16 {
        dist.fill(u16::MAX);
        queue.clear();
        dist[usize::from(start)] = 0;
        queue.push(start);
        let mut head = 0;
        while let Some(&u) = queue.get(head) {
            head += 1;
            let next = dist[usize::from(u)] + 1;
            for &v in &dense[usize::from(u)] {
                if dist[usize::from(v)] == u16::MAX {
                    dist[usize::from(v)] = next;
                    max = max.max(next);
                    queue.push(v);
                }
            }
        }
    }
    Some(usize::from(max))
}

/// Pure BFS over directed non-down graph edges of a `/v1/graph` body.
fn check_live_graph_diameter_bfs(cfg: &AgentConfig, graph_json: &str) -> Option<LiveGraphCheck> {
    let val: serde_json::Value = serde_json::from_str(graph_json).ok()?;
    let edges = val.get("edges")?.as_array()?;
    let mut adj: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
    for e in edges {
        if e.get("link_down")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let Some(src) = e
            .get("src")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
        else {
            continue;
        };
        let Some(dst) = e
            .get("dst")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
        else {
            continue;
        };
        adj.entry(src).or_default().push(dst);
    }
    let start = cfg.probe.node_id.get();
    let mut dist: BTreeMap<u16, usize> = BTreeMap::new();
    let mut q = std::collections::VecDeque::new();
    dist.insert(start, 0);
    q.push_back(start);
    while let Some(u) = q.pop_front() {
        let du = dist[&u];
        if let Some(nbrs) = adj.get(&u) {
            for &v in nbrs {
                if let std::collections::btree_map::Entry::Vacant(slot) = dist.entry(v) {
                    slot.insert(du + 1);
                    q.push_back(v);
                }
            }
        }
    }
    let max_ecc = dist.values().copied().max().unwrap_or(0);
    let mut warns = Vec::new();
    let mut has_disjoint = false;
    for p in &cfg.policies {
        if p.objective == veer_common::ObjectiveKind::DisjointPair {
            has_disjoint = true;
        }
        let backend = p.backend.unwrap_or(cfg.default_backend);
        let max_hops = veer_dataplane::create_backend(backend).max_hops();
        if let Some(&hops) = dist.get(&p.endpoint.get()) {
            if hops > max_hops {
                warns.push(format!(
                    "[L9] policy '{}' endpoint {} is {hops} hops away (> {} max hops for {})",
                    p.name,
                    p.endpoint,
                    max_hops,
                    backend.as_str()
                ));
            }
        }
    }
    if has_disjoint && max_ecc >= 4 {
        warns.push(format!(
            "[L9] live graph eccentricity is {max_ecc} hops with DisjointPair policy (backup paths may hit 5-hop uSID cap)"
        ));
    }
    Some(LiveGraphCheck {
        warns,
        local_ecc: max_ecc,
        diameter: all_pairs_diameter(&adj),
    })
}

#[derive(Default)]
struct ScaleLines {
    fails: Vec<String>,
    warns: Vec<String>,
    infos: Vec<String>,
    remediations: Vec<String>,
    /// Live-graph status, shown whatever the verdict.
    live: Option<String>,
}

/// `L9` + `L16` live checks. The daemon's view is the subgraph within `lsa_flood_ttl`
/// hops, whose diameter can exceed the real one, so it is not quoted as the required
/// TTL once the view may be truncated.
fn apply_live_graph_check(cfg: &AgentConfig, body: Option<&str>, out: &mut ScaleLines) {
    let Some(live) = body.and_then(|b| check_live_graph_diameter_bfs(cfg, b)) else {
        out.live = Some("[L9/L16] live graph unavailable; hop checks not run".to_string());
        return;
    };
    let ecc = live.local_ecc;
    let ttl = usize::from(cfg.lsa_flood_ttl);
    // Below the TTL no node can lie beyond the flood horizon.
    let truncated = ecc >= ttl;
    let diameter_label = if truncated {
        "view diameter"
    } else {
        "mesh diameter"
    };
    let (hops, what) = match live.diameter {
        Some(d) => (d, diameter_label),
        None => (ecc, "local eccentricity"),
    };
    let note = if truncated {
        " (view may be truncated by lsa_flood_ttl)"
    } else {
        ""
    };
    if hops > ttl {
        out.fails.push(format!(
            "[L16] live graph {what} {hops} hops exceeds configured lsa_flood_ttl = {ttl}{note}"
        ));
        out.remediations.push(if truncated && ttl < 16 {
            "Raise lsa_flood_ttl stepwise on every node and re-run doctor; the truncated view cannot tell the required value".to_string()
        } else if hops > 16 {
            "Shorten the topology: lsa_flood_ttl cannot exceed 16, so flooded LSAs cannot reach every node".to_string()
        } else {
            format!("Raise lsa_flood_ttl >= {hops} on every node so flooded LSAs reach every node")
        });
    }
    out.live = Some(match live.diameter {
        Some(d) => format!(
            "[L9] live graph eccentricity={ecc} hops, [L16] {diameter_label}={d} hops{note}"
        ),
        None => format!(
            "[L9] live graph eccentricity={ecc} hops, [L16] N > {L16_APSP_MAX_NODES}: all-pairs BFS skipped, local eccentricity is a lower bound"
        ),
    });
    if !live.warns.is_empty() {
        out.warns.extend(live.warns);
        out.remediations.push(
            "Keep mesh diameter <= 5 hops for srv6-usid/srv6-full (<= 4 for DisjointPair backups)"
                .to_string(),
        );
    }
}

fn check_sid_partition(cfg: Option<&AgentConfig>) -> DoctorCheck {
    let Some(cfg) = cfg else {
        return DoctorCheck {
            id: "sid_partition",
            name: "16-bit SID function partition",
            status: CheckStatus::Skip,
            detail: "no --config provided; pass --config to verify service_func stays within 0xD000..=0xD0FF".to_string(),
            remediation: None,
        };
    };
    let findings = veer_common::sid_space::audit_config_sid_partition(cfg);
    if !findings.is_empty() {
        DoctorCheck {
            id: "sid_partition",
            name: "16-bit SID function partition",
            status: CheckStatus::Fail,
            detail: findings.join("; "),
            remediation: Some(
                "Assign global and per-policy service_func values inside 0xD000..=0xD0FF (l3-vrf-decap) to avoid collisions with Flex DT, uA (0xE000..=0xEFFF), and L2 End.DX2 (0xF800..=0xFEFF)".to_string(),
            ),
        }
    } else {
        let overrides = cfg
            .policies
            .iter()
            .filter(|p| p.service_func.is_some())
            .count();
        DoctorCheck {
            id: "sid_partition",
            name: "16-bit SID function partition",
            status: CheckStatus::Pass,
            detail: format!(
                "global service_func=0x{:04x} and {overrides} policy override(s) within 0xD000..=0xD0FF (l3-vrf-decap)",
                cfg.service_func
            ),
            remediation: None,
        }
    }
}

/// Returns the L2 overlay encapsulation overhead `L` (bytes) for supported Route B link kinds.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn l2_overlay_overhead_bytes(kind: &str) -> Option<u16> {
    match kind {
        "gretap" => Some(38),    // IPv4 20 + GRE 4 + Eth 14
        "ip6gretap" => Some(58), // IPv6 40 + GRE 4 + Eth 14
        "vxlan" => Some(50),     // IPv4 20 + UDP 8 + VXLAN 8 + Eth 14
        "l2tp" => Some(38), // L2TPv3-IP l2spec none: IPv4 20 + Session 4 + Eth 14 (+4 if default l2spec)
        _ => None,
    }
}

/// Evaluates `U - S - L` for a single Route B L2 link against the 1280 B IPv6 minimum and
/// device MTU silent-blackhole check.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn evaluate_l2_mtu_entry(
    underlay_u: u16,
    srv6_s: u16,
    overlay_l: u16,
    dev_mtu: u32,
) -> Result<u16, String> {
    let budget = underlay_u.saturating_sub(srv6_s).saturating_sub(overlay_l);
    if budget < 1280 {
        return Err(format!(
            "customer MTU budget U-S-L = {underlay_u}-{srv6_s}-{overlay_l} = {budget} B < 1280 B IPv6 minimum"
        ));
    }
    if dev_mtu > budget as u32 {
        return Err(format!(
            "device MTU {dev_mtu} B exceeds customer MTU budget {budget} B (U={underlay_u}, S={srv6_s}, L={overlay_l}; silent blackhole)"
        ));
    }
    Ok(budget)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn evaluate_l2_mtu_links(
    cfg: &AgentConfig,
    links: &[veer_dataplane::DetailedLinkInfo],
) -> DoctorCheck {
    let mut iface_mtus: BTreeMap<&str, u32> = BTreeMap::new();
    for l in links {
        iface_mtus.insert(l.name.as_str(), l.mtu);
    }
    let mut min_u = u16::MAX;
    for adj in &cfg.probe.adjacencies {
        for tx in adj.resolved_transports() {
            let eff = if let Some(&real) = iface_mtus.get(tx.iface.as_str()) {
                u16::try_from(real)
                    .unwrap_or(u16::MAX)
                    .min(tx.configured_mtu)
            } else {
                tx.configured_mtu
            };
            min_u = min_u.min(eff);
        }
    }
    if min_u == u16::MAX {
        return DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Skip,
            detail: "config has no adjacencies to derive underlay MTU U".to_string(),
            remediation: None,
        };
    }

    let mut worst_s = create_backend(cfg.default_backend)
        .real_overhead(create_backend(cfg.default_backend).max_hops());
    for p in &cfg.policies {
        if let Some(bk) = p.backend {
            let b = create_backend(bk);
            worst_s = worst_s.max(b.real_overhead(b.max_hops()));
        }
    }

    let mut fails = Vec::new();
    let mut ok_details = Vec::new();
    for l in links {
        let detected_kind = match l.kind.as_deref() {
            Some(k) if l2_overlay_overhead_bytes(k).is_some() => Some(k),
            None if l.name.starts_with("l2tp") => Some("l2tp"),
            _ => None,
        };
        let Some(kind) = detected_kind else {
            continue;
        };
        let Some(ov_l) = l2_overlay_overhead_bytes(kind) else {
            continue;
        };
        match evaluate_l2_mtu_entry(min_u, worst_s, ov_l, l.mtu) {
            Ok(budget) => ok_details.push(format!(
                "{}({kind}): mtu={} <= budget={} (U={min_u},S={worst_s},L={ov_l})",
                l.name, l.mtu, budget
            )),
            Err(reason) => fails.push(format!("{}({kind}): {reason}", l.name)),
        }
    }

    if !fails.is_empty() {
        DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Fail,
            detail: fails.join("; "),
            remediation: Some(
                "Lower L2 link MTU to <= U - S - L (or raise underlay MTU / enforce policy min_path_mtu); see docs/l2-route-b.md".to_string(),
            ),
        }
    } else if ok_details.is_empty() {
        DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Pass,
            detail: format!(
                "no Route B L2 overlay links (gretap/ip6gretap/vxlan/l2tp) found in netns (U={min_u} B, S={worst_s} B)"
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Pass,
            detail: ok_details.join("; "),
            remediation: None,
        }
    }
}

fn check_l2_mtu(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let Some(c) = cfg else {
        return DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Skip,
            detail: "no --config provided; pass --config to inspect Route B L2 overlay MTUs in target netns".to_string(),
            remediation: None,
        };
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ns_handle, c);
        DoctorCheck {
            id: "l2_mtu",
            name: "Route B L2 overlay MTU budget",
            status: CheckStatus::Skip,
            detail: "netlink L2 link inspection requires Linux".to_string(),
            remediation: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Some(ns) = ns_handle else {
            return DoctorCheck {
                id: "l2_mtu",
                name: "Route B L2 overlay MTU budget",
                status: CheckStatus::Skip,
                detail: "target netns unavailable; cannot inspect Route B L2 links".to_string(),
                remediation: None,
            };
        };
        let mut prog = match veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(
            ns.clone(),
            c.route_proto,
        ) {
            Ok(p) => p,
            Err(e) => {
                return DoctorCheck {
                    id: "l2_mtu",
                    name: "Route B L2 overlay MTU budget",
                    status: CheckStatus::Warn,
                    detail: format!("failed to open netlink in netns: {e}"),
                    remediation: None,
                };
            }
        };
        match prog.list_all_links_detailed() {
            Ok(links) => evaluate_l2_mtu_links(c, &links),
            Err(e) => DoctorCheck {
                id: "l2_mtu",
                name: "Route B L2 overlay MTU budget",
                status: CheckStatus::Warn,
                detail: format!("RTM_GETLINK dump failed: {e}"),
                remediation: None,
            },
        }
    }
}

/// Pure-Rust parser for a single Linux rtnetlink `RTM_NEWQDISC` payload (`struct tcmsg` + TLVs).
/// Returns `Some((ifindex, flow_plimit, is_root))` when the qdisc kind is `"fq"` and
/// `TCA_FQ_FLOW_PLIMIT` is present (`Gate W1 P2-10`: distinguishes root vs `mq` child qdiscs).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_netlink_fq_qdisc_msg(payload: &[u8]) -> Option<(i32, u32, bool)> {
    const TCMSG_LEN: usize = 20; // sizeof(struct tcmsg)
    const TC_H_ROOT: u32 = 0xFFFF_FFFF;
    const TCA_KIND: u16 = 1;
    const TCA_OPTIONS: u16 = 2;
    const TCA_FQ_FLOW_PLIMIT: u16 = 2;
    if payload.len() < TCMSG_LEN {
        return None;
    }
    let ifindex = i32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let tcm_parent = u32::from_ne_bytes(payload[12..16].try_into().ok()?);
    let is_root = tcm_parent == TC_H_ROOT;
    let mut is_fq = false;
    let mut flow_plimit: Option<u32> = None;
    let mut off = TCMSG_LEN;
    while off + 4 <= payload.len() {
        let nla_len = u16::from_ne_bytes(payload[off..off + 2].try_into().ok()?) as usize;
        let nla_type = u16::from_ne_bytes(payload[off + 2..off + 4].try_into().ok()?) & 0x3fff;
        if nla_len < 4 || off + nla_len > payload.len() {
            break;
        }
        let val = &payload[off + 4..off + nla_len];
        if nla_type == TCA_KIND {
            let trimmed = val.split(|&b| b == 0).next().unwrap_or(val);
            if trimmed == b"fq" {
                is_fq = true;
            }
        } else if nla_type == TCA_OPTIONS {
            let mut sub = 0usize;
            while sub + 4 <= val.len() {
                let slen = u16::from_ne_bytes(val[sub..sub + 2].try_into().ok()?) as usize;
                let stype = u16::from_ne_bytes(val[sub + 2..sub + 4].try_into().ok()?) & 0x3fff;
                if slen < 4 || sub + slen > val.len() {
                    break;
                }
                if stype == TCA_FQ_FLOW_PLIMIT && slen >= 8 {
                    flow_plimit = Some(u32::from_ne_bytes(val[sub + 4..sub + 8].try_into().ok()?));
                }
                sub += (slen + 3) & !3;
            }
        }
        off += (nla_len + 3) & !3;
    }
    if is_fq {
        flow_plimit.map(|lim| (ifindex, lim, is_root))
    } else {
        None
    }
}

/// Parses `tc qdisc show` text output and returns `(iface, flow_limit)` for non-loopback
/// interfaces running `qdisc fq` with `flow_limit <= 256` (11-node WAN S1 BDP check).
#[cfg_attr(not(test), allow(dead_code))]
fn parse_tc_qdisc_fq_flow_limits(raw: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 || toks[0] != "qdisc" || toks[1] != "fq" {
            continue;
        }
        let mut iface: Option<&str> = None;
        let mut flow_limit: Option<u32> = None;
        let mut i = 2;
        while i + 1 < toks.len() {
            match toks[i] {
                "dev" => {
                    iface = Some(toks[i + 1]);
                    i += 2;
                }
                "flow_limit" => {
                    let v = toks[i + 1].trim_end_matches('p');
                    flow_limit = v.parse::<u32>().ok();
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let (Some(dev), Some(lim)) = (iface, flow_limit) {
            if dev != "lo" && lim <= 256 {
                out.push((dev.to_string(), lim));
            }
        }
    }
    out
}

/// Inspects root-netns underlay qdiscs via read-only `RTM_GETQDISC` netlink dump (zero subprocesses)
/// and returns non-loopback interfaces running `fq` with `flow_limit <= 256`.
#[cfg(target_os = "linux")]
fn detect_low_fq_flow_limit_underlays() -> Vec<(String, u32, bool)> {
    const RTM_NEWQDISC: u16 = 36;
    const RTM_GETQDISC: u16 = 38;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Vec::new();
    }
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    if unsafe {
        libc::bind(
            fd,
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(fd) };
        return Vec::new();
    }
    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // 16 B nlmsghdr + 20 B struct tcmsg (all zero = dump all qdiscs).
    let mut req = [0u8; 36];
    req[0..4].copy_from_slice(&(36u32).to_ne_bytes());
    req[4..6].copy_from_slice(&RTM_GETQDISC.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let sent = unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) };
    if sent != req.len() as isize {
        unsafe { libc::close(fd) };
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut buf = vec![0u8; 32768];
    'recv_loop: loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 16 <= n {
            let msg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if msg_len < 16 || off + msg_len > n {
                break;
            }
            if msg_type == NLMSG_DONE || msg_type == NLMSG_ERROR {
                break 'recv_loop;
            }
            if msg_type == RTM_NEWQDISC {
                if let Some((ifidx, lim, is_root)) =
                    parse_netlink_fq_qdisc_msg(&buf[off + 16..off + msg_len])
                {
                    if lim <= 256 && seen.insert(ifidx) {
                        let mut name_buf = [0u8; libc::IF_NAMESIZE];
                        let ptr = unsafe {
                            libc::if_indextoname(ifidx as u32, name_buf.as_mut_ptr().cast())
                        };
                        let name = if !ptr.is_null() {
                            let nul = name_buf
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(name_buf.len());
                            String::from_utf8_lossy(&name_buf[..nul]).into_owned()
                        } else {
                            format!("if{ifidx}")
                        };
                        if name != "lo" {
                            out.push((name, lim, is_root));
                        }
                    }
                }
            }
            off += (msg_len + 3) & !3;
        }
    }
    unsafe { libc::close(fd) };
    out.sort();
    out
}

#[cfg(not(target_os = "linux"))]
fn detect_low_fq_flow_limit_underlays() -> Vec<(String, u32, bool)> {
    Vec::new()
}

fn check_scale_headroom(cfg: Option<&AgentConfig>) -> DoctorCheck {
    let Some(cfg) = cfg else {
        return DoctorCheck {
            id: "scale_headroom",
            name: "Control-plane scale headroom & limits",
            status: CheckStatus::Skip,
            detail: "no --config provided; pass --config to evaluate flood DB capacities, FD budget, and Prometheus cardinality".to_string(),
            remediation: None,
        };
    };

    let fd_limit =
        detect_running_veerd_nofile_limit().unwrap_or(veer_common::scale::DEFAULT_SYSTEMD_NOFILE);
    let rep = veer_common::scale::assess_with_fd_limit(cfg, fd_limit);

    let mut out = ScaleLines::default();

    for f in &rep.findings {
        let msg = format!("[{}] {}", f.id, f.detail);
        match f.severity {
            veer_common::scale::ScaleSeverity::Fail => out.fails.push(msg),
            veer_common::scale::ScaleSeverity::Warn => out.warns.push(msg),
            veer_common::scale::ScaleSeverity::Info => out.infos.push(msg),
        }
        if let Some(ref r) = f.remediation {
            if !out.remediations.contains(r) {
                out.remediations.push(r.clone());
            }
        }
    }

    // L9 + L16: Live hop-count checks via loopback /v1/graph.
    let graph = http_get_loopback_fast(&cfg.probe.metrics_bind, "/v1/graph");
    apply_live_graph_check(cfg, graph.as_deref(), &mut out);
    // 11-node WAN S1 finding + Gate W1 P2-10: warn if any root-netns underlay NIC runs `fq` with
    // `flow_limit <= 256`, tailoring remediation for single-queue root vs multi-queue (`mq`) child qdiscs.
    for (iface, flow_limit, is_root) in detect_low_fq_flow_limit_underlays() {
        out.warns.push(format!(
            "[FQ_BDP] underlay NIC '{iface}' runs fq with flow_limit {flow_limit} <= 256 (below trans-continental single-WG-5-tuple BDP)"
        ));
        let rem = if is_root {
            format!(
                "Raise fq flow_limit (e.g. `tc qdisc replace dev {iface} root fq limit 20000 flow_limit 4096`) or use fq_codel + Track B multi-Color isolation (see docs/runbook.md)"
            )
        } else {
            format!(
                "Underlay NIC '{iface}' uses a multi-queue parent qdisc (e.g. mq); update per-queue child qdiscs (`tc qdisc replace dev {iface} parent <major>:<minor> fq limit 20000 flow_limit 4096`) or set `sysctl -w net.core.default_qdisc=fq_codel` without replacing root mq (see docs/runbook.md)"
            )
        };
        if !out.remediations.contains(&rem) {
            out.remediations.push(rem);
        }
    }

    let summary = format!(
        "N_est={} (caps: lsa={}, edge_keys={}), fds={}/{}, prom~{} series",
        rep.summary.estimated_nodes,
        rep.summary.capacities.lsa_origins,
        rep.summary.capacities.edge_keys,
        rep.summary.estimated_fds,
        rep.summary.fd_limit,
        rep.summary.estimated_prometheus_series,
    );
    assemble_scale_check(&summary, out)
}

fn assemble_scale_check(summary: &str, out: ScaleLines) -> DoctorCheck {
    let ScaleLines {
        fails,
        warns,
        infos,
        remediations,
        live,
    } = out;

    if !fails.is_empty() {
        let mut all = fails;
        all.extend(warns);
        all.extend(live);
        DoctorCheck {
            id: "scale_headroom",
            name: "Control-plane scale headroom & limits",
            status: CheckStatus::Fail,
            detail: all.join("; "),
            remediation: (!remediations.is_empty()).then(|| remediations.join("; ")),
        }
    } else if !warns.is_empty() {
        DoctorCheck {
            id: "scale_headroom",
            name: "Control-plane scale headroom & limits",
            status: CheckStatus::Warn,
            detail: warns.into_iter().chain(live).collect::<Vec<_>>().join("; "),
            remediation: (!remediations.is_empty()).then(|| remediations.join("; ")),
        }
    } else {
        DoctorCheck {
            id: "scale_headroom",
            name: "Control-plane scale headroom & limits",
            status: CheckStatus::Pass,
            detail: std::iter::once(summary.to_string())
                .chain(infos)
                .chain(live)
                .collect::<Vec<_>>()
                .join("; "),
            remediation: None,
        }
    }
}

/// Check #17 (`v0.7.0` Wave 2 PR 5): `wg_pq_psk` native `veer-pqk/1` hybrid PQ PSK rotation checks.
/// Inspects config gates, `wg_public_key` coverage, WireGuard genl presence, and (when netns is
/// accessible) aggregate zero-PSK and stalled-handshake counts without ever printing PSK bytes.
fn check_wg_pq_psk(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let Some(cfg) = cfg else {
        return DoctorCheck {
            id: "wg_pq_psk",
            name: "Post-quantum WireGuard PSK rotation (veer-pqk/1)",
            status: CheckStatus::Skip,
            detail: "no --config provided; pass --config to audit veer-pqk/1 settings".to_string(),
            remediation: None,
        };
    };
    if !cfg.wg_pq_psk_enabled {
        return DoctorCheck {
            id: "wg_pq_psk",
            name: "Post-quantum WireGuard PSK rotation (veer-pqk/1)",
            status: CheckStatus::Skip,
            detail: "wg_pq_psk_enabled is false (native veer-pqk/1 disabled; external Rosenpass coexistence allowed)".to_string(),
            remediation: None,
        };
    }

    let mut fails = Vec::new();
    let mut warns = Vec::new();
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut infos: Vec<String> = Vec::new();

    if cfg.identity.mode == veer_common::IdentityMode::Off {
        fails.push("identity.mode is off (required for veer-pqk/1 authentication)".to_string());
    }
    if !cfg.wg_psk_writes() {
        fails.push(
            "wg_psk_write_enabled (default: wg_write_enabled) is false (required for kernel PSK installation)"
                .to_string(),
        );
    }
    if cfg.wg_pq_port < 1024
        || cfg.wg_pq_port == cfg.probe.probe_port
        || cfg.wg_pq_port == cfg.fast_probe_port
    {
        fails.push(format!(
            "wg_pq_port {} collides with reserved/probe/S-BFD ports",
            cfg.wg_pq_port
        ));
    }

    let mut pq_targets: Vec<(String, [u8; 32])> = Vec::new();
    let mut missing_pk_ifaces: Vec<String> = Vec::new();
    for adj in &cfg.probe.adjacencies {
        for tx in adj.resolved_transports() {
            match tx.wg_public_key.as_deref() {
                Some(pk_s) => match veer_common::parse_wg_key_32(pk_s) {
                    Ok(pk) => pq_targets.push((tx.iface, pk)),
                    Err(_) => fails.push(format!("invalid wg_public_key on '{}'", tx.iface)),
                },
                None => missing_pk_ifaces.push(tx.iface),
            }
        }
    }
    if !missing_pk_ifaces.is_empty() {
        warns.push(format!(
            "{} transport(s) missing wg_public_key ({})",
            missing_pk_ifaces.len(),
            missing_pk_ifaces.join(", ")
        ));
    }
    if pq_targets.is_empty() {
        warns.push(
            "no adjacency transport has wg_public_key configured for PQ rotation".to_string(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        match veer_dataplane::WgNetlinkClient::probe_family() {
            Ok(fam_id) => infos.push(format!("wireguard genl family_id={fam_id}")),
            Err(e) => fails.push(format!("wireguard genl unavailable: {e}")),
        }
        if let Some(ns) = ns_handle {
            if !pq_targets.is_empty() {
                match veer_dataplane::WgNetlinkClient::open_with_handle(ns) {
                    Ok(mut client) => {
                        let mut audited_ok_count = 0usize;
                        let mut zero_psk_count = 0usize;
                        let mut nonzero_no_hs_count = 0usize;
                        let mut stalled_count = 0usize;
                        let mut audit_errors = 0usize;
                        let mut dev_cache: std::collections::BTreeMap<
                            String,
                            Result<veer_dataplane::WgDeviceInfo, String>,
                        > = std::collections::BTreeMap::new();
                        for (ifname, pk) in &pq_targets {
                            if !dev_cache.contains_key(ifname) {
                                dev_cache.insert(ifname.clone(), client.get_device(ifname));
                            }
                            let dev_ok = match dev_cache.get(ifname) {
                                Some(Ok(d)) => Some(d),
                                Some(Err(e)) => {
                                    audit_errors += 1;
                                    warns.push(format!("WG_CMD_GET_DEVICE({ifname}) failed: {e}"));
                                    None
                                }
                                None => None,
                            };
                            let is_zero_opt = match client.peer_psk_is_zero(ifname, pk) {
                                Ok(z) => {
                                    audited_ok_count += 1;
                                    if z {
                                        zero_psk_count += 1;
                                    }
                                    Some(z)
                                }
                                Err(e) => {
                                    audit_errors += 1;
                                    warns.push(format!(
                                        "PQ peer PSK audit failed on '{ifname}': {e}"
                                    ));
                                    None
                                }
                            };
                            if let Some(peer) = dev_ok.and_then(|d| d.peers.get(pk)) {
                                if peer.last_handshake_age_s.is_some_and(|age| age > 135) {
                                    stalled_count += 1;
                                }
                                if peer.last_handshake_unix_s.is_none()
                                    && is_zero_opt == Some(false)
                                {
                                    nonzero_no_hs_count += 1;
                                }
                            } else if dev_ok.is_some() {
                                audit_errors += 1;
                                warns.push(format!(
                                    "configured wg_public_key not found on WireGuard device '{ifname}'"
                                ));
                            }
                        }
                        infos.push(format!(
                            "audited {audited_ok_count}/{} PQ peer(s): zero_psk={} stalled_gt_135s={} errors={}",
                            pq_targets.len(),
                            zero_psk_count,
                            stalled_count,
                            audit_errors
                        ));
                        if zero_psk_count > 0 && !cfg.wg_pq_drain {
                            warns.push(format!(
                                "{zero_psk_count} PQ peer(s) currently have an all-zero PSK (not yet rotated or degraded_zero)"
                            ));
                        }
                        if nonzero_no_hs_count > 0 {
                            warns.push(format!(
                                "{nonzero_no_hs_count} PQ peer(s) have a non-zero PSK with no handshake (leave static PresharedKey unset in WireGuard config for native veer-pqk/1)"
                            ));
                        }
                        if stalled_count > 0 {
                            warns.push(format!(
                                "{stalled_count} PQ peer(s) have handshake age > 135 s (ladder threshold)"
                            ));
                        }
                    }
                    Err(e) => warns.push(format!("cannot open WG netlink in netns: {e}")),
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ns_handle;

    warns.push(
        "ensure no external PSK writer (e.g. Rosenpass) runs concurrently on the same WireGuard interfaces"
            .to_string(),
    );

    if !fails.is_empty() {
        DoctorCheck {
            id: "wg_pq_psk",
            name: "Post-quantum WireGuard PSK rotation (veer-pqk/1)",
            status: CheckStatus::Fail,
            detail: fails.join("; "),
            remediation: Some(
                "Enable identity.mode != off, wg_psk_write_enabled = true (or the wg_write_enabled umbrella), set a non-colliding wg_pq_port >= 1024, and configure wg_public_key on PQ transports (see docs/pq-wireguard.md)"
                    .to_string(),
            ),
        }
    } else if warns.len() > 1 {
        DoctorCheck {
            id: "wg_pq_psk",
            name: "Post-quantum WireGuard PSK rotation (veer-pqk/1)",
            status: CheckStatus::Warn,
            detail: format!("{}; {}", infos.join("; "), warns.join("; ")),
            remediation: Some(
                "Check missing wg_public_key entries, zero-PSK/stalled peers, and verify no external Rosenpass process writes PSKs on these interfaces"
                    .to_string(),
            ),
        }
    } else {
        DoctorCheck {
            id: "wg_pq_psk",
            name: "Post-quantum WireGuard PSK rotation (veer-pqk/1)",
            status: CheckStatus::Pass,
            detail: format!(
                "wg_pq_port={} drain={} ({}; note: {})",
                cfg.wg_pq_port,
                cfg.wg_pq_drain,
                infos.join("; "),
                warns[0]
            ),
            remediation: None,
        }
    }
}

/// Pure evaluator for Check #18 (`l2_services`): audits config, DX2 partition collisions,
/// pinned `te_l2_pw_map`/`te_l2_pw_stats` ABI, per-AC TCX ingress attachment, AC MTU vs
/// derived `max_frame`, `sr_dev` existence/MTU/MAC (`02:56:45:45:52:01`), and AC zero-IP hygiene.
struct L2DoctorObserved<'a> {
    map_abi_ok: Result<String, String>,
    stats_abi_ok: Result<String, String>,
    expected_prog_id: Option<u32>,
    links: Option<&'a [veer_dataplane::DetailedLinkInfo]>,
    iface_addrs: Option<&'a BTreeMap<u32, Vec<veer_dataplane::ObservedIfaceAddr>>>,
    tcx_progs_by_ifindex: &'a BTreeMap<u32, Result<Vec<u32>, String>>,
}

fn evaluate_l2_services_check(cfg: &AgentConfig, obs: &L2DoctorObserved<'_>) -> DoctorCheck {
    let mut fails = Vec::new();
    let mut warns = Vec::new();
    let mut infos = Vec::new();

    infos.push(format!(
        "{} service(s), l2_write_enabled={}, pin_dir={}",
        cfg.l2_services.len(),
        cfg.l2_write_enabled,
        cfg.effective_l2_pw_pin_dir()
    ));

    if cfg.l2_write_enabled {
        if cfg.identity.mode == veer_common::IdentityMode::Off {
            fails
                .push("l2_write_enabled=true requires identity.mode != off at runtime".to_string());
        }
        if cfg.execution_mode != veer_common::ExecutionMode::Apply {
            warns.push(format!(
                "l2_write_enabled=true has no write effect in execution_mode={}",
                cfg.execution_mode.as_str()
            ));
        }
    }

    // DX2 / SID partition collision check.
    for finding in veer_common::sid_space::audit_config_sid_partition(cfg) {
        if finding.contains("l2_service") || finding.contains("l2-end-dx2") {
            fails.push(finding);
        }
    }

    // Pinned map & stats ABI check.
    match &obs.map_abi_ok {
        Ok(msg) => infos.push(format!("map:{msg}")),
        Err(e) => {
            let m = format!("te_l2_pw_map ABI/pin check failed: {e}");
            if cfg.l2_write_enabled {
                fails.push(m);
            } else {
                warns.push(m);
            }
        }
    }
    match &obs.stats_abi_ok {
        Ok(msg) => infos.push(format!("stats:{msg}")),
        Err(e) => {
            let m = format!("te_l2_pw_stats ABI/pin check failed: {e}");
            if cfg.l2_write_enabled {
                fails.push(m);
            } else {
                warns.push(m);
            }
        }
    }

    // Derive conservative underlay MTU budget U and SRv6 L2 encap overhead S.
    let mut min_u = u16::MAX;
    let mut iface_mtus: BTreeMap<&str, u32> = BTreeMap::new();
    if let Some(links) = obs.links {
        for l in links {
            iface_mtus.insert(l.name.as_str(), l.mtu);
        }
    }
    for adj in &cfg.probe.adjacencies {
        for tx in adj.resolved_transports() {
            let eff = if let Some(&real) = iface_mtus.get(tx.iface.as_str()) {
                u16::try_from(real)
                    .unwrap_or(u16::MAX)
                    .min(tx.configured_mtu)
            } else {
                tx.configured_mtu
            };
            min_u = min_u.min(eff);
        }
    }
    let eff_u = if min_u == u16::MAX {
        1420
    } else {
        min_u.max(1280)
    };
    let worst_s_l3: u16 = if cfg.usid_max_containers >= 2 { 64 } else { 40 };

    if let Some(links) = obs.links {
        let link_by_name: BTreeMap<&str, &veer_dataplane::DetailedLinkInfo> =
            links.iter().map(|l| (l.name.as_str(), l)).collect();

        // Check redirect target sr_dev: existence, MTU, and Gate W3 P1-1 TE_L2_OUTER_DST_MAC.
        match link_by_name.get(cfg.sr_dev.as_str()) {
            None => fails.push(format!(
                "redirect target '{}' not found in target netns",
                cfg.sr_dev
            )),
            Some(sr) => {
                if sr.mtu < 1280 {
                    fails.push(format!(
                        "redirect target '{}' MTU {} < 1280",
                        sr.name, sr.mtu
                    ));
                } else if sr.mtu < eff_u as u32 {
                    warns.push(format!(
                        "redirect target '{}' MTU {} < underlay MTU {eff_u}",
                        sr.name, sr.mtu
                    ));
                }
                match sr.mac {
                    Some(mac) if mac == veer_ebpf::l2_abi::TE_L2_OUTER_DST_MAC => {
                        infos.push(format!(
                            "sr_dev={}({}; mtu={})",
                            sr.name,
                            veer_ebpf::l2_abi::TE_L2_OUTER_DST_MAC_STR,
                            sr.mtu
                        ));
                    }
                    Some(mac) => {
                        let got = format!(
                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                        );
                        let msg = format!(
                            "redirect target '{}' MAC {} != required TE_L2_OUTER_DST_MAC ({})",
                            sr.name,
                            got,
                            veer_ebpf::l2_abi::TE_L2_OUTER_DST_MAC_STR
                        );
                        if cfg.l2_write_enabled {
                            fails.push(msg);
                        } else {
                            warns.push(msg);
                        }
                    }
                    None => warns.push(format!(
                        "redirect target '{}' has no Ethernet MAC (expected {})",
                        sr.name,
                        veer_ebpf::l2_abi::TE_L2_OUTER_DST_MAC_STR
                    )),
                }
            }
        }

        // Group services by unique AC interface for link/TCX/IP/MTU checks.
        let mut checked_acs: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut min_tagged_ce_mtu: Option<u16> = None;
        for svc in &cfg.l2_services {
            let Some(ac_link) = link_by_name.get(svc.ac_iface.as_str()) else {
                if checked_acs.insert(svc.ac_iface.as_str()) {
                    fails.push(format!(
                        "AC interface '{}' not found in target netns",
                        svc.ac_iface
                    ));
                }
                continue;
            };

            let svc_s: u16 = if svc.color >= 128 { 40 } else { worst_s_l3 };
            let svc_u: u16 = if svc.color >= 128 {
                cfg.flex_algos
                    .iter()
                    .find(|f| f.algo == svc.color)
                    .and_then(|f| f.min_link_mtu)
                    .unwrap_or(eff_u)
                    .max(1280)
            } else {
                eff_u
            };
            let max_frame = svc_u.saturating_sub(svc_s);
            let vlan_extra: u32 = if svc.vlan > 0 && !svc.vlan_strip {
                4
            } else {
                0
            };
            let ac_frame_len = ac_link.mtu.saturating_add(14).saturating_add(vlan_extra);
            // Gate W4 P1-6: End.DX2 checks `skb->len - 14 > odev->mtu`, which for an unstripped
            // 802.1Q tagged frame of IP MTU M is `M + 4 > AC_MTU`. Report safe tagged CE MTU.
            let safe_tagged_ce_mtu = (ac_link.mtu as u16)
                .saturating_sub(4)
                .min(max_frame.saturating_sub(18));
            if !svc.vlan_strip {
                min_tagged_ce_mtu = Some(match min_tagged_ce_mtu {
                    Some(cur) => cur.min(safe_tagged_ce_mtu),
                    None => safe_tagged_ce_mtu,
                });
            }
            if svc.vlan_strip {
                // Gate W4 P2-15: Document/warn that vlan_strip is ingress-only in v0.7.0.
                warns.push(format!(
                    "service '{}' sets vlan_strip=true (ingress-only 802.1Q strip; egress does not push a VLAN tag in v0.7.0)",
                    svc.name
                ));
            }
            if ac_frame_len > max_frame as u32 {
                let rec_mtu = max_frame.saturating_sub(14 + vlan_extra as u16);
                let msg = format!(
                    "service '{}' AC '{}' frame={} B (mtu={}+14{}) exceeds max_frame={} B (U={}, S={}); lower AC MTU to <= {rec_mtu} (tagged CE IP MTU <= {safe_tagged_ce_mtu})",
                    svc.name,
                    svc.ac_iface,
                    ac_frame_len,
                    ac_link.mtu,
                    if vlan_extra > 0 { "+4" } else { "" },
                    max_frame,
                    svc_u,
                    svc_s
                );
                if cfg.l2_write_enabled {
                    fails.push(msg);
                } else {
                    warns.push(msg);
                }
            } else if !svc.vlan_strip && safe_tagged_ce_mtu < 1280 {
                warns.push(format!(
                    "service '{}' AC '{}' mtu={} leaves safe tagged CE IP MTU={} B (< 1280 IPv6 minimum; raise AC MTU or use untagged)",
                    svc.name, svc.ac_iface, ac_link.mtu, safe_tagged_ce_mtu
                ));
            }

            if !checked_acs.insert(svc.ac_iface.as_str()) {
                continue;
            }

            // TCX ingress attachment check.
            match obs.tcx_progs_by_ifindex.get(&ac_link.ifindex) {
                Some(Ok(ids)) if ids.is_empty() => {
                    let msg = format!("AC '{}' has no TCX ingress program attached", svc.ac_iface);
                    if cfg.l2_write_enabled {
                        fails.push(msg);
                    } else {
                        warns.push(msg);
                    }
                }
                Some(Ok(ids)) => {
                    if let Some(exp_id) = obs.expected_prog_id {
                        if !ids.contains(&exp_id) {
                            let msg = format!(
                                "AC '{}' TCX ingress prog_ids={ids:?} does not include pinned te_l2_pw_encap id={exp_id}",
                                svc.ac_iface
                            );
                            if cfg.l2_write_enabled {
                                fails.push(msg);
                            } else {
                                warns.push(msg);
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    warns.push(format!("TCX query failed on AC '{}': {e}", svc.ac_iface))
                }
                None => warns.push(format!(
                    "TCX attachment not probed on AC '{}'",
                    svc.ac_iface
                )),
            }

            // AC zero-IP hygiene check: fail on IPv4 or global IPv6, warn on fe80:: link-local.
            if let Some(addrs) = obs.iface_addrs.and_then(|m| m.get(&ac_link.ifindex)) {
                let mut non_ll = Vec::new();
                let mut ll = Vec::new();
                for a in addrs {
                    if a.is_link_local {
                        ll.push(a.addr.as_str());
                    } else {
                        non_ll.push(a.addr.as_str());
                    }
                }
                if !non_ll.is_empty() {
                    fails.push(format!(
                        "AC '{}' carries IP address(es) [{}] (L2 ACs must be pure L2 with no IP config)",
                        svc.ac_iface,
                        non_ll.join(", ")
                    ));
                }
                if !ll.is_empty() {
                    warns.push(format!(
                        "AC '{}' has IPv6 link-local [{}] (consider `ip link set dev {} addrgenmode none`)",
                        svc.ac_iface,
                        ll.join(", "),
                        svc.ac_iface
                    ));
                }
            }
        }
        if let Some(tmtu) = min_tagged_ce_mtu {
            infos.push(format!("tagged_ce_mtu<={tmtu}"));
        }
    }

    if !fails.is_empty() {
        let mut all = fails;
        all.extend(warns);
        DoctorCheck {
            id: "l2_services",
            name: "Route C L2 E-Line services (ABI, TCX, MTU, AC hygiene)",
            status: CheckStatus::Fail,
            detail: all.join("; "),
            remediation: Some(
                "Run `sudo NETNS=<ns> ./scripts/ebpf/attach-l2pw.sh <ac...>`, strip IP addresses from AC interfaces, align AC/CE MTU <= U - S - 14, and verify sr0 MAC is 02:56:45:45:52:01 (see docs/l2-abi-v1.md)"
                    .to_string(),
            ),
        }
    } else if !warns.is_empty() {
        DoctorCheck {
            id: "l2_services",
            name: "Route C L2 E-Line services (ABI, TCX, MTU, AC hygiene)",
            status: CheckStatus::Warn,
            detail: format!("{}; {}", infos.join("; "), warns.join("; ")),
            remediation: Some(
                "Attach te_l2_pw via scripts/ebpf/attach-l2pw.sh, set `addrgenmode none` on L2 ACs, and verify AC/CE MTU <= max_frame - 14"
                    .to_string(),
            ),
        }
    } else {
        DoctorCheck {
            id: "l2_services",
            name: "Route C L2 E-Line services (ABI, TCX, MTU, AC hygiene)",
            status: CheckStatus::Pass,
            detail: infos.join("; "),
            remediation: None,
        }
    }
}

/// Check #18 (`v0.7.0` Wave 4 PR 9): Route C L2 E-Line services audit.
fn check_l2_services(
    ns_handle: Option<&veer_common::NetnsHandle>,
    cfg: Option<&AgentConfig>,
) -> DoctorCheck {
    let Some(cfg) = cfg else {
        return DoctorCheck {
            id: "l2_services",
            name: "Route C L2 E-Line services (ABI, TCX, MTU, AC hygiene)",
            status: CheckStatus::Skip,
            detail: "no --config provided; pass --config to audit [[l2_services]]".to_string(),
            remediation: None,
        };
    };
    if cfg.l2_services.is_empty() {
        return DoctorCheck {
            id: "l2_services",
            name: "Route C L2 E-Line services (ABI, TCX, MTU, AC hygiene)",
            status: CheckStatus::Skip,
            detail: "no [[l2_services]] configured".to_string(),
            remediation: None,
        };
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = ns_handle;
        let empty_tcx = BTreeMap::new();
        let obs = L2DoctorObserved {
            map_abi_ok: Err("BPF syscall requires Linux".to_string()),
            stats_abi_ok: Err("BPF syscall requires Linux".to_string()),
            expected_prog_id: None,
            links: None,
            iface_addrs: None,
            tcx_progs_by_ifindex: &empty_tcx,
        };
        let mut chk = evaluate_l2_services_check(cfg, &obs);
        if chk.status == CheckStatus::Warn {
            chk.status = CheckStatus::Skip;
            chk.detail = format!("Linux netlink/eBPF inspection required ({})", chk.detail);
        }
        chk
    }

    #[cfg(target_os = "linux")]
    {
        let pin_dir = cfg.effective_l2_pw_pin_dir();
        let map_abi_ok = veer_ebpf::L2PwMap::open_checked(pin_dir, true)
            .map(|_| "ABI ok (HASH, ks=8, vs=80, max=2048)".to_string());
        let stats_abi_ok = veer_ebpf::read_l2_pw_stats(pin_dir).map(|st| {
            format!(
                "ABI ok (passed={}, drop_mf={})",
                st.passed, st.dropped_max_frame
            )
        });
        let expected_prog_id = Path::new(pin_dir)
            .parent()
            .map(|p| p.join("progs").join("te_l2_pw_encap"))
            .and_then(|pp| veer_ebpf::read_pinned_prog_id(&pp.to_string_lossy()).ok());

        let mut links_opt = None;
        let mut addrs_opt = None;
        let mut tcx_map: BTreeMap<u32, Result<Vec<u32>, String>> = BTreeMap::new();
        if let Some(ns) = ns_handle {
            if let Ok(mut prog) = veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(
                ns.clone(),
                cfg.route_proto,
            ) {
                if let Ok(links) = prog.list_all_links_detailed() {
                    let ac_names: std::collections::BTreeSet<&str> = cfg
                        .l2_services
                        .iter()
                        .map(|s| s.ac_iface.as_str())
                        .collect();
                    for l in &links {
                        if ac_names.contains(l.name.as_str()) {
                            let idx = l.ifindex;
                            let res = ns.run(move || veer_ebpf::query_tcx_ingress_progs(idx));
                            tcx_map.insert(idx, res);
                        }
                    }
                    links_opt = Some(links);
                }
                if let Ok(addrs) = prog.list_iface_addrs() {
                    addrs_opt = Some(addrs);
                }
            }
        }
        let obs = L2DoctorObserved {
            map_abi_ok,
            stats_abi_ok,
            expected_prog_id,
            links: links_opt.as_deref(),
            iface_addrs: addrs_opt.as_ref(),
            tcx_progs_by_ifindex: &tcx_map,
        };
        evaluate_l2_services_check(cfg, &obs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_release_parser_handles_lts_and_7x() {
        assert_eq!(parse_kernel_release("6.12.15-amd64"), Some((6, 12)));
        assert_eq!(parse_kernel_release("7.0.14-34-pve"), Some((7, 0)));
        assert_eq!(parse_kernel_release("6.8.0-49-generic"), Some((6, 8)));
        assert_eq!(parse_kernel_release("not-a-kernel"), None);
    }

    #[test]
    fn cap_eff_parser_detects_missing_caps() {
        let status = "Name:\tveerctl\nCapPrm:\t0000000000000000\nCapEff:\t0000000000003000\n";
        let eff = parse_cap_eff(status).unwrap();
        assert_eq!(eff, 0x3000); // CAP_NET_ADMIN (12) + CAP_NET_RAW (13)
        let miss = missing_capabilities(eff);
        assert_eq!(miss, vec!["CAP_SYS_ADMIN", "CAP_PERFMON", "CAP_BPF"]);

        let full = (1u64 << 12) | (1u64 << 13) | (1u64 << 21) | (1u64 << 38) | (1u64 << 39);
        assert!(missing_capabilities(full).is_empty());
    }

    #[test]
    fn rt_protos_parser_handles_comments_and_hex() {
        let raw = "# reserved\n42\tbabel\n186 bgp # debian frr\n0xc7 veer\n";
        let m = parse_rt_protos(raw);
        assert_eq!(m.get(&42).map(String::as_str), Some("babel"));
        assert_eq!(m.get(&186).map(String::as_str), Some("bgp"));
        assert_eq!(m.get(&199).map(String::as_str), Some("veer"));
    }

    #[test]
    fn bind_addr_redacts_non_loopback() {
        assert_eq!(redact_bind_addr("127.0.0.1:9186"), "127.0.0.1:9186");
        assert_eq!(redact_bind_addr("[::1]:9186"), "[::1]:9186");
        assert_eq!(redact_bind_addr("203.0.113.10:9186"), "<redacted>:9186");
    }

    #[test]
    fn exit_code_follows_0_pass_2_warn_1_fail() {
        let mk = |status| DoctorCheck {
            id: "x",
            name: "x",
            status,
            detail: String::new(),
            remediation: None,
        };
        assert_eq!(
            summarize_checks(&[mk(CheckStatus::Pass), mk(CheckStatus::Skip)]).exit_code,
            0
        );
        assert_eq!(
            summarize_checks(&[mk(CheckStatus::Pass), mk(CheckStatus::Warn)]).exit_code,
            2
        );
        assert_eq!(
            summarize_checks(&[mk(CheckStatus::Warn), mk(CheckStatus::Fail)]).exit_code,
            1
        );
    }

    #[test]
    fn rule_pref_bands_and_external_table_detection() {
        assert!(is_veer_v4_rule_pref(500));
        assert!(is_veer_v4_rule_pref(798));
        assert!(!is_veer_v4_rule_pref(799));
        assert!(is_veer_v4_rule_pref(800));
        assert!(is_veer_v4_rule_pref(901));
        assert!(!is_veer_v4_rule_pref(902));

        assert!(is_veer_v6_rule_pref(100));
        assert!(is_veer_v6_rule_pref(101));
        assert!(!is_veer_v6_rule_pref(105));
        assert!(is_veer_v6_rule_pref(110));
        assert!(is_veer_v6_rule_pref(237));
        assert!(!is_veer_v6_rule_pref(238));

        assert_eq!(well_known_external_table_name(51820), Some("wg-quick"));
        assert_eq!(well_known_external_table_name(52), Some("tailscale"));
        assert_eq!(well_known_external_table_name(1010), None);
    }

    #[test]
    fn multi_transport_static_check_passes_and_warns_appropriately() {
        let ok_toml = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2-4"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_addr6 = "fd7e:7e01:12::2"
configured_mtu = 1420
capacity_mbps = 300.0
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-n2-6"
local_addr = "10.98.212.1"
remote_addr = "10.98.212.2"
remote_addr6 = "fd7e:7e01:212::2"
configured_mtu = 1400
underlay = "ipv6"
"#;
        let cfg = AgentConfig::from_toml_str(ok_toml).unwrap();
        let chk = check_multi_transport(None, Some(&cfg));
        assert_eq!(chk.status, CheckStatus::Pass);

        // Missing remote_addr6 with flex_algos triggers Warn.
        let warn_toml = format!(
            "{}\n[[flex_algos]]\nalgo = 128\nula_prefix = \"fd7e:7e80\"\ntable_id = 1128\nroute_proto = 200\n",
            ok_toml.replace("remote_addr6 = \"fd7e:7e01:212::2\"\n", "")
        );
        let warn_cfg = AgentConfig::from_toml_str(&warn_toml).unwrap();
        let warn_chk = check_multi_transport(None, Some(&warn_cfg));
        assert_eq!(warn_chk.status, CheckStatus::Warn);

        // Helper tests for nft IPv6 rpfilter, AllowedIPs coverage, and endpoint family match.
        assert!(detect_nft_ipv6_rpfilter(
            "table inet filter {\n  chain prerouting {\n    fib saddr . iif oif missing drop\n  }\n}"
        ));
        assert!(detect_nft_ipv6_rpfilter(
            "table ip6 raw {\n  chain prerouting {\n    fib saddr . iif oif missing reject\n  }\n}"
        ));
        assert!(!detect_nft_ipv6_rpfilter(
            "table ip filter {\n  chain prerouting {\n    fib saddr . iif oif missing drop\n  }\n}"
        ));
        assert!(!detect_nft_ipv6_rpfilter(
            "table inet filter { chain input { accept } }"
        ));

        let blk: std::net::Ipv6Addr = "fd7e:7e00::".parse().unwrap();
        assert!(allowed_ips_covers_v6_block(
            &[(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)],
            blk,
            32
        ));
        assert!(allowed_ips_covers_v6_block(
            &[(std::net::IpAddr::V6(blk), 32)],
            blk,
            32
        ));
        assert!(!allowed_ips_covers_v6_block(
            &[(std::net::IpAddr::V6("fd7e:7e00:1::".parse().unwrap()), 48)],
            blk,
            32
        ));

        assert!(endpoint_matches_underlay(
            "198.51.100.1:51900".parse().unwrap(),
            veer_common::UnderlayFamily::Ipv4
        ));
        assert!(endpoint_matches_underlay(
            "[::ffff:198.51.100.1]:51900".parse().unwrap(),
            veer_common::UnderlayFamily::Ipv4
        ));
        assert!(!endpoint_matches_underlay(
            "[::ffff:198.51.100.1]:51900".parse().unwrap(),
            veer_common::UnderlayFamily::Ipv6
        ));
        assert!(!endpoint_matches_underlay(
            "198.51.100.1:51900".parse().unwrap(),
            veer_common::UnderlayFamily::Ipv6
        ));
        assert!(endpoint_matches_underlay(
            "[2001:db8::1]:51900".parse().unwrap(),
            veer_common::UnderlayFamily::Ipv6
        ));
    }

    #[test]
    fn scale_headroom_check_covers_skip_pass_warn_and_l9_bfs() {
        assert_eq!(check_scale_headroom(None).status, CheckStatus::Skip);

        assert_eq!(
            parse_proc_nofile_soft_limit("Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 524288               files\n"),
            Some(1024)
        );

        let small_toml = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19999"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
max_nodes = 16
flood_evict_after_s = 3600

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0

[[policies]]
name = "c10"
dst_prefix = "10.10.0.0/24"
color = 10
endpoint = 7
table_id = 1010
objective = "min-latency"
"#;
        let cfg = AgentConfig::from_toml_str(small_toml).unwrap();
        let chk = check_scale_headroom(Some(&cfg));
        assert_eq!(chk.status, CheckStatus::Pass);

        // High max_nodes with prometheus_local_edges_only = false triggers L6 Warn.
        let big_toml = small_toml.replace("max_nodes = 16", "max_nodes = 50");
        let big_cfg = AgentConfig::from_toml_str(&big_toml).unwrap();
        let big_chk = check_scale_headroom(Some(&big_cfg));
        assert_eq!(big_chk.status, CheckStatus::Warn);
        assert!(big_chk.detail.contains("[L6]"));

        // L9 BFS: 6-hop chain 1->2->3->4->5->6->7 triggers >5 hop warning for endpoint 7.
        let chain_json = r#"{"edges":[
            {"src":1,"dst":2,"link_down":false},
            {"src":2,"dst":3,"link_down":false},
            {"src":3,"dst":4,"link_down":false},
            {"src":4,"dst":5,"link_down":false},
            {"src":5,"dst":6,"link_down":false},
            {"src":6,"dst":7,"link_down":false}
        ]}"#;
        let live = check_live_graph_diameter_bfs(&cfg, chain_json).unwrap();
        assert_eq!(live.local_ecc, 6);
        assert_eq!(live.diameter, Some(6));
        assert_eq!(live.warns.len(), 1);
        assert!(live.warns[0].contains("[L9]"));
    }

    fn graph_json(edges: &[(u16, u16, bool)]) -> String {
        let edges: Vec<String> = edges
            .iter()
            .map(|(s, d, down)| format!(r#"{{"src":{s},"dst":{d},"link_down":{down}}}"#))
            .collect();
        format!(r#"{{"edges":[{}]}}"#, edges.join(","))
    }

    fn bidir_chain(ids: &[u16]) -> Vec<(u16, u16, bool)> {
        ids.windows(2)
            .flat_map(|w| [(w[0], w[1], false), (w[1], w[0], false)])
            .collect()
    }

    fn l16_cfg() -> AgentConfig {
        AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19999"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0
"#,
        )
        .unwrap()
    }

    fn graph_of(edges: &[(u16, u16, bool)]) -> LiveGraphCheck {
        check_live_graph_diameter_bfs(&l16_cfg(), &graph_json(edges)).unwrap()
    }

    #[test]
    fn l16_all_pairs_diameter_exceeds_local_eccentricity() {
        // Local node 1 sits in the middle of a 9-node chain.
        let mut cfg = l16_cfg();
        cfg.lsa_flood_ttl = 5;
        let json = graph_json(&bidir_chain(&[5, 4, 3, 2, 1, 6, 7, 8, 9]));
        let live = check_live_graph_diameter_bfs(&cfg, &json).unwrap();
        assert_eq!(live.local_ecc, 4);
        assert_eq!(live.diameter, Some(8));

        let mut out = ScaleLines::default();
        apply_live_graph_check(&cfg, Some(&json), &mut out);
        assert_eq!(out.fails.len(), 1, "{:?}", out.fails);
        assert!(out.fails[0].contains("[L16]") && out.fails[0].contains("diameter 8"));
        assert!(out.remediations[0].contains("lsa_flood_ttl >= 8"));
        let detail = assemble_scale_check("s", out).detail;
        assert!(detail.contains("eccentricity=4") && detail.contains("diameter=8"));
    }

    #[test]
    fn l16_diameter_above_ttl_limit_asks_to_shorten_topology() {
        // Local node 1 mid-chain: eccentricity 9 < ttl 16, so the view is complete.
        let ids: Vec<u16> = (2..=9).rev().chain([1]).chain(10..=18).collect();
        let mut cfg = l16_cfg();
        cfg.lsa_flood_ttl = 16;
        let mut out = ScaleLines::default();
        apply_live_graph_check(&cfg, Some(&graph_json(&bidir_chain(&ids))), &mut out);
        assert!(out.remediations.iter().any(|r| r.contains("Shorten")));
        assert!(!out.remediations.iter().any(|r| r.contains(">= 17")));
    }

    #[test]
    fn l16_truncated_view_does_not_quote_its_diameter_as_required_ttl() {
        // 22-node ring (diameter 11) seen with ttl 10: a 21-node chain of diameter 20.
        let ids: Vec<u16> = (2..=11).rev().chain([1]).chain(12..=21).collect();
        let mut cfg = l16_cfg();
        cfg.lsa_flood_ttl = 10;
        let mut out = ScaleLines::default();
        apply_live_graph_check(&cfg, Some(&graph_json(&bidir_chain(&ids))), &mut out);
        assert_eq!(out.fails.len(), 1, "{:?}", out.fails);
        let chk = assemble_scale_check("s", out);
        assert_eq!(chk.status, CheckStatus::Fail);
        assert!(chk.detail.contains("may be truncated"), "{}", chk.detail);
        assert!(!chk.detail.contains("mesh diameter"), "{}", chk.detail);
        let rem = chk.remediation.unwrap();
        assert!(!rem.contains("Shorten") && !rem.contains(">= 20"), "{rem}");
        assert!(rem.contains("re-run"), "{rem}");
    }

    #[test]
    fn l16_truncated_view_at_max_ttl_asks_to_shorten_topology() {
        let ids: Vec<u16> = (2..=17).rev().chain([1]).chain(18..=33).collect();
        let mut cfg = l16_cfg();
        cfg.lsa_flood_ttl = 16;
        let mut out = ScaleLines::default();
        apply_live_graph_check(&cfg, Some(&graph_json(&bidir_chain(&ids))), &mut out);
        assert!(out.remediations.iter().any(|r| r.contains("Shorten")));
    }

    #[test]
    fn l16_live_status_is_shown_when_scale_headroom_warns_or_fails() {
        for fail in [false, true] {
            let mut out = ScaleLines::default();
            apply_live_graph_check(&l16_cfg(), None, &mut out);
            out.warns.push("[FQ_BDP] w".to_string());
            if fail {
                out.fails.push("[X] f".to_string());
            }
            let detail = assemble_scale_check("s", out).detail;
            assert!(detail.contains("live graph unavailable"), "{detail}");
        }

        let mut out = ScaleLines::default();
        let json = graph_json(&bidir_chain(&[1, 2, 3]));
        apply_live_graph_check(&l16_cfg(), Some(&json), &mut out);
        out.warns.push("[L9] w".to_string());
        let detail = assemble_scale_check("s", out).detail;
        assert!(detail.contains("mesh diameter=2"), "{detail}");
    }

    #[test]
    fn l16_diameter_ignores_link_down_and_respects_direction() {
        let mut ring = bidir_chain(&[1, 2, 3, 4, 5, 6, 1]);
        assert_eq!(graph_of(&ring).diameter, Some(3));
        ring[0].2 = true; // 1->2 down: 1 reaches 2 the long way round.
        assert_eq!(graph_of(&ring).diameter, Some(5));

        // One-way edges are not traversed backwards.
        let one_way = [(2, 1, false), (3, 2, false)];
        let live = graph_of(&one_way);
        assert_eq!(live.local_ecc, 0);
        assert_eq!(live.diameter, Some(2));
    }

    #[test]
    fn l16_diameter_disconnected_and_empty() {
        let mut edges = bidir_chain(&[10, 11, 12, 13]);
        edges.extend(bidir_chain(&[1, 2]));
        let live = graph_of(&edges);
        assert_eq!(live.local_ecc, 1);
        assert_eq!(live.diameter, Some(3));

        let live = graph_of(&[]);
        assert_eq!(live.local_ecc, 0);
        assert_eq!(live.diameter, Some(0));
    }

    #[test]
    fn l16_diameter_skips_above_1024_nodes() {
        // A star around node 1; sink-only leaves still count as nodes.
        let star: Vec<(u16, u16, bool)> = (2..=1024).map(|n| (1, n, false)).collect();
        assert_eq!(graph_of(&star).diameter, Some(1));

        let mut over = star;
        over.push((1, 1025, false));
        assert_eq!(graph_of(&over).diameter, None);

        let mut out = ScaleLines::default();
        apply_live_graph_check(&l16_cfg(), Some(&graph_json(&over)), &mut out);
        assert!(out.fails.is_empty());
        assert!(out.live.unwrap().contains("all-pairs BFS skipped"));
    }

    #[test]
    fn l16_unavailable_live_graph_is_reported() {
        for body in [None, Some("not json")] {
            let mut out = ScaleLines::default();
            apply_live_graph_check(&l16_cfg(), body, &mut out);
            assert!(out.fails.is_empty() && out.warns.is_empty());
            assert!(out.live.unwrap().contains("live graph unavailable"));
        }
    }

    /// 11-node WAN S1 finding: both `RTM_GETQDISC` netlink and `tc qdisc show` parsers warn
    /// on non-loopback `fq` interfaces with `flow_limit <= 256` and pass on `4096` / `fq_codel`.
    #[test]
    fn doctor_fq_flow_limit_parser_warns_below_256() {
        let sample = "\
qdisc noqueue 0: dev lo root refcnt 2
qdisc fq 8001: dev enp0s6 root refcnt 2 limit 10000p flow_limit 100p buckets 1024 orphan_mask 1023
qdisc fq 8002: dev eth1 root refcnt 2 limit 20000p flow_limit 256p buckets 1024
qdisc fq 8003: dev eth2 root refcnt 2 limit 20000p flow_limit 4096p buckets 1024
qdisc fq_codel 0: dev wg0 root refcnt 2 limit 10240p flows 1024
qdisc fq 8004: dev lo root refcnt 2 limit 10000p flow_limit 100p
";
        let got = parse_tc_qdisc_fq_flow_limits(sample);
        assert_eq!(
            got,
            vec![("enp0s6".to_string(), 100), ("eth1".to_string(), 256)]
        );

        // Synthetic RTM_NEWQDISC binary payload: tcmsg (ifindex=5) + TCA_KIND("fq\0") + TCA_OPTIONS(TCA_FQ_FLOW_PLIMIT=100).
        let mut msg = vec![0u8; 20];
        msg[4..8].copy_from_slice(&5i32.to_ne_bytes());
        // TCA_KIND (type=1, len=7 -> padded 8): "fq\0"
        msg.extend_from_slice(&7u16.to_ne_bytes());
        msg.extend_from_slice(&1u16.to_ne_bytes());
        msg.extend_from_slice(b"fq\0\0");
        // TCA_OPTIONS (type=2, len=12): nested TCA_FQ_FLOW_PLIMIT (type=2, len=8, val=100)
        msg.extend_from_slice(&12u16.to_ne_bytes());
        msg.extend_from_slice(&2u16.to_ne_bytes());
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&2u16.to_ne_bytes());
        msg.extend_from_slice(&100u32.to_ne_bytes());
        assert_eq!(parse_netlink_fq_qdisc_msg(&msg), Some((5, 100, false)));
        // TC_H_ROOT (0xFFFF_FFFF) at tcm_parent offset 12..16 reports is_root = true.
        msg[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_ne_bytes());
        assert_eq!(parse_netlink_fq_qdisc_msg(&msg), Some((5, 100, true)));

        // Non-fq qdisc ("fq_codel\0") returns None.
        let mut codel = vec![0u8; 20];
        codel[4..8].copy_from_slice(&6i32.to_ne_bytes());
        codel.extend_from_slice(&13u16.to_ne_bytes());
        codel.extend_from_slice(&1u16.to_ne_bytes());
        codel.extend_from_slice(b"fq_codel\0\0\0\0");
        assert_eq!(parse_netlink_fq_qdisc_msg(&codel), None);
    }

    #[test]
    fn sid_partition_doctor_check_pass_fail_skip() {
        assert_eq!(check_sid_partition(None).status, CheckStatus::Skip);

        let clean_toml = r#"
service_func = 0xD010
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let clean = AgentConfig::from_toml_str(clean_toml).unwrap();
        assert_eq!(check_sid_partition(Some(&clean)).status, CheckStatus::Pass);

        // Collision with v0.7 End.DX2 (0xF800) fails doctor check #15 while still validating config.
        let bad_toml = clean_toml.replace("0xD010", "0xF800");
        let bad = AgentConfig::from_toml_str(&bad_toml).unwrap();
        let chk = check_sid_partition(Some(&bad));
        assert_eq!(chk.status, CheckStatus::Fail);
        assert!(chk.detail.contains("l2-end-dx2"));
    }

    #[test]
    fn mtu_overhead_warns_on_flex_min_link_mtu_and_infeasible_policy_mtu() {
        let toml = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19998"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1128
route_proto = 200
min_link_mtu = 1400

[[policies]]
name = "jumbo-c10"
dst_prefix = "10.10.0.0/24"
color = 10
endpoint = 2
table_id = 1010
objective = "min-latency"
min_path_mtu = 1500
"#;
        let cfg = AgentConfig::from_toml_str(toml).unwrap();
        let chk = check_mtu_overhead(None, Some(&cfg));
        assert_eq!(chk.status, CheckStatus::Warn);
        assert!(chk.detail.contains("min_link_mtu=1400"));
        assert!(chk.detail.contains("min_path_mtu=1500"));
    }

    #[test]
    fn l2_mtu_matrix_fail_pass_across_s_and_l() {
        assert_eq!(check_l2_mtu(None, None).status, CheckStatus::Skip);

        // Full S in {40, 64, 80} x L in {0, 14, 18, 38, 50} matrix at U=1420 (WG) and U=1380 (constrained).
        for &u in &[1380u16, 1420u16, 1500u16] {
            for &s in &[40u16, 64u16, 80u16] {
                for &l in &[0u16, 14u16, 18u16, 38u16, 50u16] {
                    let expected = u - s - l;
                    if expected < 1280 {
                        assert!(
                            evaluate_l2_mtu_entry(u, s, l, expected as u32).is_err(),
                            "U={u} S={s} L={l} -> {expected} < 1280 must FAIL"
                        );
                    } else {
                        assert_eq!(
                            evaluate_l2_mtu_entry(u, s, l, expected as u32).unwrap(),
                            expected,
                            "U={u} S={s} L={l} exact budget must PASS"
                        );
                        assert!(
                            evaluate_l2_mtu_entry(u, s, l, (expected + 1) as u32).is_err(),
                            "U={u} S={s} L={l} dev_mtu > budget must FAIL (silent blackhole)"
                        );
                    }
                }
            }
        }

        // End-to-end link evaluator check across gretap, ip6gretap, vxlan, l2tp.
        let toml = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19997"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0
"#;
        let cfg = AgentConfig::from_toml_str(toml).unwrap();
        let mk_link = |name: &str, kind: Option<&str>, mtu: u32| veer_dataplane::DetailedLinkInfo {
            name: name.to_string(),
            ifindex: 10,
            mtu,
            is_virtual: true,
            kind: kind.map(str::to_string),
            mac: None,
        };
        let ok_links = vec![
            mk_link("wg-n2", Some("wireguard"), 1420),
            mk_link("gt0", Some("gretap"), 1342),
            mk_link("gt6", Some("ip6gretap"), 1322),
            mk_link("vx0", Some("vxlan"), 1330),
            mk_link("l2tp0", Some("l2tp"), 1342),
        ];
        let pass_chk = evaluate_l2_mtu_links(&cfg, &ok_links);
        assert_eq!(pass_chk.status, CheckStatus::Pass, "{pass_chk:?}");
        assert!(pass_chk
            .detail
            .contains("gt0(gretap): mtu=1342 <= budget=1342"));
        assert!(pass_chk
            .detail
            .contains("vx0(vxlan): mtu=1330 <= budget=1330"));

        let blackhole_links = vec![
            mk_link("wg-n2", Some("wireguard"), 1420),
            mk_link("vx0", Some("vxlan"), 1350), // > 1330 -> silent blackhole FAIL
        ];
        let fail_chk = evaluate_l2_mtu_links(&cfg, &blackhole_links);
        assert_eq!(fail_chk.status, CheckStatus::Fail);
        assert!(fail_chk.detail.contains("silent blackhole"));
    }

    #[test]
    fn wg_pq_psk_doctor_check_gates_and_skip() {
        assert_eq!(check_wg_pq_psk(None, None).status, CheckStatus::Skip);

        let base = r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19996"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 100.0
"#;
        let off_cfg = AgentConfig::from_toml_str(base).unwrap();
        assert_eq!(
            check_wg_pq_psk(None, Some(&off_cfg)).status,
            CheckStatus::Skip
        );

        let pq_toml = format!(
            "wg_write_enabled = true\nwg_pq_psk_enabled = true\nwg_pq_port = 52040\n[identity]\nmode = \"enforce\"\nmesh_admin_pk = \"{}\"\nnode_key_path = \"/tmp/k\"\nregistry_path = \"/tmp/r\"\n{base}wg_public_key = \"{}\"\n",
            "aa".repeat(32),
            "bb".repeat(32)
        );
        let pq_cfg = AgentConfig::from_toml_str(&pq_toml).unwrap();
        pq_cfg.validate().unwrap();
        let chk = check_wg_pq_psk(None, Some(&pq_cfg));
        assert_eq!(chk.id, "wg_pq_psk");
        assert!(matches!(
            chk.status,
            CheckStatus::Pass | CheckStatus::Warn | CheckStatus::Fail
        ));

        let mut split = pq_cfg.clone();
        split.wg_write_enabled = false;
        split.wg_psk_write_enabled = Some(true);
        split.validate().unwrap();
        assert!(!check_wg_pq_psk(None, Some(&split))
            .detail
            .contains("kernel PSK installation"));
        split.wg_write_enabled = true;
        split.wg_psk_write_enabled = Some(false);
        let chk = check_wg_pq_psk(None, Some(&split));
        assert_eq!(chk.status, CheckStatus::Fail);
        assert!(
            chk.detail.contains("wg_psk_write_enabled"),
            "{}",
            chk.detail
        );
    }

    #[test]
    fn l2_services_doctor_check_matrix() {
        assert_eq!(check_l2_services(None, None).status, CheckStatus::Skip);

        let toml = r#"
execution_mode = "apply"
l2_write_enabled = true
default_backend = "srv6-usid"
sr_dev = "sr0"
[identity]
mode = "enforce"
mesh_admin_pk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
node_key_path = "/tmp/k"
registry_path = "/tmp/r"
[probe]
node_id = 1
node_name = "pe1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19995"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = 7
peer_name = "pe7"
iface = "wg-pe7"
local_addr = "10.98.17.1"
remote_addr = "10.98.17.2"
configured_mtu = 1420
capacity_mbps = 500.0
[[policies]]
name = "to-pe7-c10"
endpoint = 7
color = 10
objective = "min-latency"
dst_prefix = "10.99.7.0/24"
table_id = 1010
[[l2_services]]
name = "eline-a"
egress = 7
color = 10
ac_iface = "ac0"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801
"#;
        let cfg = AgentConfig::from_toml_str(toml).unwrap();
        let good_links = vec![
            veer_dataplane::DetailedLinkInfo {
                name: "wg-pe7".to_string(),
                ifindex: 2,
                mtu: 1420,
                is_virtual: true,
                kind: Some("wireguard".to_string()),
                mac: None,
            },
            veer_dataplane::DetailedLinkInfo {
                name: "sr0".to_string(),
                ifindex: 3,
                mtu: 1500,
                is_virtual: true,
                kind: Some("dummy".to_string()),
                mac: Some(veer_ebpf::l2_abi::TE_L2_OUTER_DST_MAC),
            },
            veer_dataplane::DetailedLinkInfo {
                name: "ac0".to_string(),
                ifindex: 10,
                mtu: 1342, // default usid_max_containers=2 (S=64): 1342 + 14 = 1356 <= 1420 - 64
                is_virtual: true,
                kind: Some("veth".to_string()),
                mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]),
            },
        ];
        let empty_addrs: BTreeMap<u32, Vec<veer_dataplane::ObservedIfaceAddr>> = BTreeMap::new();
        let mut good_tcx = BTreeMap::new();
        good_tcx.insert(10u32, Ok(vec![42u32]));

        let ok_chk = evaluate_l2_services_check(
            &cfg,
            &L2DoctorObserved {
                map_abi_ok: Ok("ABI ok".to_string()),
                stats_abi_ok: Ok("ABI ok".to_string()),
                expected_prog_id: Some(42),
                links: Some(&good_links),
                iface_addrs: Some(&empty_addrs),
                tcx_progs_by_ifindex: &good_tcx,
            },
        );
        assert_eq!(ok_chk.status, CheckStatus::Pass, "{ok_chk:?}");

        // 1. AC with IPv4 address -> Fail
        let mut bad_addrs = BTreeMap::new();
        bad_addrs.insert(
            10u32,
            vec![veer_dataplane::ObservedIfaceAddr {
                family: 2,
                addr: "198.51.100.1/24".to_string(),
                is_link_local: false,
            }],
        );
        let ip_fail = evaluate_l2_services_check(
            &cfg,
            &L2DoctorObserved {
                map_abi_ok: Ok("ABI ok".to_string()),
                stats_abi_ok: Ok("ABI ok".to_string()),
                expected_prog_id: Some(42),
                links: Some(&good_links),
                iface_addrs: Some(&bad_addrs),
                tcx_progs_by_ifindex: &good_tcx,
            },
        );
        assert_eq!(ip_fail.status, CheckStatus::Fail);
        assert!(ip_fail.detail.contains("carries IP address"));

        // 2. Wrong sr0 MAC (Gate W3 P1-1) -> Fail
        let mut wrong_mac_links = good_links.clone();
        wrong_mac_links[1].mac = Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
        let mac_fail = evaluate_l2_services_check(
            &cfg,
            &L2DoctorObserved {
                map_abi_ok: Ok("ABI ok".to_string()),
                stats_abi_ok: Ok("ABI ok".to_string()),
                expected_prog_id: Some(42),
                links: Some(&wrong_mac_links),
                iface_addrs: Some(&empty_addrs),
                tcx_progs_by_ifindex: &good_tcx,
            },
        );
        assert_eq!(mac_fail.status, CheckStatus::Fail);
        assert!(mac_fail.detail.contains("TE_L2_OUTER_DST_MAC"));

        // 3. AC MTU exceeding max_frame -> Fail
        let mut big_ac = good_links.clone();
        big_ac[2].mtu = 1500; // 1514 > 1380
        let mtu_fail = evaluate_l2_services_check(
            &cfg,
            &L2DoctorObserved {
                map_abi_ok: Ok("ABI ok".to_string()),
                stats_abi_ok: Ok("ABI ok".to_string()),
                expected_prog_id: Some(42),
                links: Some(&big_ac),
                iface_addrs: Some(&empty_addrs),
                tcx_progs_by_ifindex: &good_tcx,
            },
        );
        assert_eq!(mtu_fail.status, CheckStatus::Fail);
        assert!(mtu_fail.detail.contains("exceeds max_frame"));

        // 4. Missing TCX attachment -> Fail
        let mut no_tcx = BTreeMap::new();
        no_tcx.insert(10u32, Ok(Vec::new()));
        let tcx_fail = evaluate_l2_services_check(
            &cfg,
            &L2DoctorObserved {
                map_abi_ok: Ok("ABI ok".to_string()),
                stats_abi_ok: Ok("ABI ok".to_string()),
                expected_prog_id: Some(42),
                links: Some(&good_links),
                iface_addrs: Some(&empty_addrs),
                tcx_progs_by_ifindex: &no_tcx,
            },
        );
        assert_eq!(tcx_fail.status, CheckStatus::Fail);
        assert!(tcx_fail.detail.contains("no TCX ingress program"));
    }
}
