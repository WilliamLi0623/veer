// SPDX-License-Identifier: MIT OR Apache-2.0
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use veer_common::{AgentConfig, DataplaneKind, NodeId};

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub out: PathBuf,
    pub netns: String,
    pub netns_explicit: bool,
    pub node_id: u16,
    pub node_name: Option<String>,
    pub metrics_bind: String,
    pub backend: DataplaneKind,
    pub route_proto: u8,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            out: PathBuf::new(),
            netns: "srv6-lab".to_string(),
            netns_explicit: false,
            node_id: 1,
            node_name: None,
            metrics_bind: "127.0.0.1:9186".to_string(),
            backend: DataplaneKind::Srv6Usid,
            route_proto: 199,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredWgLink {
    pub iface: String,
    pub mtu: u32,
}

pub fn print_init_usage() {
    println!(
        "veerctl init --out <path> [--netns <ns>] [--node-id <1..65535>] [--node-name <name>] [--metrics-bind <127.0.0.1:9186>] [--backend srv6-usid|srv6-full|sr-mpls] [--route-proto <199>]"
    );
}

pub fn parse_backend(raw: &str) -> Result<DataplaneKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "srv6-usid" => Ok(DataplaneKind::Srv6Usid),
        "srv6-full" => Ok(DataplaneKind::Srv6Full),
        "sr-mpls" => Ok(DataplaneKind::SrMpls),
        other => Err(format!(
            "invalid --backend '{other}' (expected srv6-usid|srv6-full|sr-mpls)"
        )),
    }
}

pub fn parse_init_args(args: &[String]) -> Result<InitOptions, String> {
    let mut opts = InitOptions::default();
    let mut out_set = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --out".to_string())?;
                if v.is_empty() {
                    return Err("--out path must not be empty".to_string());
                }
                opts.out = PathBuf::from(v);
                out_set = true;
                i += 2;
            }
            "--netns" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --netns".to_string())?;
                opts.netns = v.clone();
                opts.netns_explicit = true;
                i += 2;
            }
            "--node-id" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --node-id".to_string())?;
                opts.node_id = v
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --node-id '{v}' (expected 1..=65535)"))?;
                i += 2;
            }
            "--node-name" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --node-name".to_string())?;
                opts.node_name = Some(v.clone());
                i += 2;
            }
            "--metrics-bind" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --metrics-bind".to_string())?;
                opts.metrics_bind = v.clone();
                i += 2;
            }
            "--backend" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --backend".to_string())?;
                opts.backend = parse_backend(v)?;
                i += 2;
            }
            "--route-proto" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --route-proto".to_string())?;
                opts.route_proto = v
                    .parse::<u8>()
                    .map_err(|_| format!("invalid --route-proto '{v}' (expected 16..=255)"))?;
                i += 2;
            }
            "-h" | "--help" => {
                print_init_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown init arg: {other}")),
        }
    }
    if !out_set {
        return Err("missing required --out <path>".to_string());
    }
    Ok(opts)
}

pub fn generate_psk_hex() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("failed to generate OS CSPRNG PSK: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn sanitize_peer_name(iface: &str, fallback_id: u16) -> String {
    let stripped = iface.strip_prefix("wg-").unwrap_or(iface);
    let cleaned: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        format!("peer-{fallback_id}")
    } else {
        cleaned
    }
}

fn is_valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clamp_wg_mtu(mtu: u32) -> u16 {
    if mtu == 0 {
        1420
    } else {
        mtu.clamp(1280, 9000) as u16
    }
}

/// Parses `wg-<peer>-<suffix>` naming convention (e.g. `wg-sjc-4`, `wg-sjc-6`, `wg-tyo-isp2`)
/// into `(peer_base, transport_name, inferred_underlay, primary_sort_rank)`.
fn split_wg_transport_name(iface: &str) -> Option<(String, String, &'static str, u8)> {
    let body = iface.strip_prefix("wg-")?;
    let (peer_raw, suffix_raw) = body.rsplit_once('-')?;
    if peer_raw.is_empty() || suffix_raw.is_empty() {
        return None;
    }
    let low = suffix_raw.to_ascii_lowercase();
    let (underlay, rank) = match low.as_str() {
        "4" | "v4" | "ipv4" => ("ipv4", 0),
        "6" | "v6" | "ipv6" => ("ipv6", 1),
        "pri" | "primary" | "t1" | "isp1" | "wan1" => ("unknown", 0),
        "sec" | "bak" | "backup" | "t2" | "isp2" | "wan2" => ("unknown", 2),
        "t3" | "isp3" | "wan3" => ("unknown", 3),
        "t4" | "isp4" | "wan4" => ("unknown", 4),
        _ => return None,
    };
    let peer: String = peer_raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let tx_name: String = low
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if peer.is_empty() || tx_name.is_empty() {
        return None;
    }
    Some((peer, tx_name, underlay, rank))
}

#[cfg(target_os = "linux")]
fn discover_wg_links(netns: &str) -> Result<Vec<DiscoveredWgLink>, String> {
    let handle = veer_common::NetnsHandle::open_checked(netns)?;
    let mut prog = veer_dataplane::NetnsRouteProgrammer::open_inspect_with_handle(handle, 199)?;
    let links = prog.list_all_links()?;
    let mut found: Vec<DiscoveredWgLink> = links
        .into_iter()
        .filter(|(name, _, _, _)| name.starts_with("wg-") && is_valid_iface_name(name))
        .map(|(iface, _, mtu, _)| DiscoveredWgLink { iface, mtu })
        .collect();
    found.sort_by(|a, b| a.iface.cmp(&b.iface));
    found.dedup_by(|a, b| a.iface == b.iface);
    Ok(found)
}

#[cfg(not(target_os = "linux"))]
fn discover_wg_links(netns: &str) -> Result<Vec<DiscoveredWgLink>, String> {
    veer_common::validate_netns_name(netns, &[], false)?;
    Ok(Vec::new())
}

/// Renders a minimal, safe-by-default (`execution_mode = "observe"`) `veerd.toml` and validates it
/// through `AgentConfig::from_toml_str` before returning.
pub fn render_starter_config(
    opts: &InitOptions,
    psk_hex: &str,
    wg_links: &[DiscoveredWgLink],
) -> Result<String, String> {
    veer_common::validate_netns_name(&opts.netns, &[], false)?;
    let _ = NodeId::new(opts.node_id)?;
    let node_name = opts
        .node_name
        .clone()
        .unwrap_or_else(|| format!("node-{}", opts.node_id));
    if node_name.is_empty()
        || node_name.len() > 32
        || !node_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid --node-name '{node_name}' (must be 1..=32 ASCII [A-Za-z0-9_-] chars)"
        ));
    }
    if opts.metrics_bind.parse::<std::net::SocketAddr>().is_err() {
        return Err(format!(
            "invalid --metrics-bind '{}' (expected ip:port, e.g. 127.0.0.1:9186)",
            opts.metrics_bind
        ));
    }

    let mut out = String::with_capacity(1536);
    out.push_str("# Veer starter configuration generated by `veerctl init`.\n");
    out.push_str(
        "# Starts in `observe` mode (read-only: zero kernel route/rule/WireGuard writes).\n",
    );
    out.push_str("# Workflow: observe -> simulate (check `veerctl plan`) -> apply.\n\n");
    out.push_str("execution_mode = \"observe\"\n");
    let _ = writeln!(out, "default_backend = \"{}\"", opts.backend.as_str());
    let _ = writeln!(out, "route_proto = {}", opts.route_proto);
    out.push_str("agent_write_enabled = false\n");
    out.push_str("wg_write_enabled = false\n");

    if !veer_common::is_default_allowlisted_netns(&opts.netns) {
        let _ = writeln!(out, "allowed_custom_netns = [\"{}\"]", opts.netns);
    }

    out.push_str("\n[probe]\n");
    let _ = writeln!(out, "node_id = {}", opts.node_id);
    let _ = writeln!(out, "node_name = \"{node_name}\"");
    let _ = writeln!(out, "netns = \"{}\"", opts.netns);
    let _ = writeln!(out, "metrics_bind = \"{}\"", opts.metrics_bind);
    let _ = writeln!(
        out,
        "# Share this 32-byte PSK securely across all nodes in the same Veer mesh."
    );
    let _ = writeln!(out, "psk_hex = \"{psk_hex}\"");

    if wg_links.is_empty() {
        out.push_str("adjacencies = []\n\n");
        out.push_str("# Add one [[probe.adjacencies]] block per underlay tunnel peer:\n");
        out.push_str("# [[probe.adjacencies]]\n");
        out.push_str("# peer_id = 2\n");
        out.push_str("# peer_name = \"peer-2\"\n");
        out.push_str("# iface = \"wg-peer2\"\n");
        out.push_str("# local_addr = \"10.200.1.1\"\n");
        out.push_str("# remote_addr = \"10.200.1.2\"\n");
        out.push_str("# configured_mtu = 1420\n");
        out.push_str("# capacity_mbps = 1000.0\n");
    } else {
        out.push_str("\n# Auto-discovered wg-* links from target netns.\n");
        out.push_str("# TODO: verify peer_id, tunnel local_addr/remote_addr, and capacity_mbps.\n");

        // Group links matching `wg-<peer>-<tx>` when >= 2 transports share the same `<peer>`.
        let mut grouped_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for link in wg_links.iter().take(256) {
            if !is_valid_iface_name(&link.iface) {
                continue;
            }
            if let Some((peer, _, _, _)) = split_wg_transport_name(&link.iface) {
                *grouped_counts.entry(peer).or_insert(0) += 1;
            }
        }
        let mut multi_groups: std::collections::BTreeMap<
            String,
            Vec<(u8, String, &'static str, &DiscoveredWgLink)>,
        > = std::collections::BTreeMap::new();
        let mut single_links: Vec<&DiscoveredWgLink> = Vec::new();
        for link in wg_links.iter().take(256) {
            if !is_valid_iface_name(&link.iface) {
                continue;
            }
            if let Some((peer, tx_name, underlay, rank)) = split_wg_transport_name(&link.iface) {
                if grouped_counts.get(&peer).copied().unwrap_or(0) >= 2 {
                    multi_groups
                        .entry(peer)
                        .or_default()
                        .push((rank, tx_name, underlay, link));
                    continue;
                }
            }
            single_links.push(link);
        }

        let mut next_peer_id: u16 = 1;
        let mut subnet_idx: u16 = 0;
        let alloc_peer_id = |next: &mut u16| -> Option<u16> {
            if *next == opts.node_id {
                *next = next.saturating_add(1);
            }
            if *next == 0 {
                return None;
            }
            let pid = *next;
            *next = next.saturating_add(1);
            Some(pid)
        };
        let alloc_subnet = |sidx: &mut u16| -> (u16, u16) {
            let cur = *sidx;
            *sidx = sidx.saturating_add(1);
            (200u16 + (cur / 254), (cur % 254) + 1)
        };

        for (peer_name, mut members) in multi_groups {
            let Some(pid) = alloc_peer_id(&mut next_peer_id) else {
                break;
            };
            members.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.3.iface.cmp(&b.3.iface)));
            let (_, _, pri_underlay, pri_link) = members[0];
            let pri_mtu = clamp_wg_mtu(pri_link.mtu);
            let (o2, o3) = alloc_subnet(&mut subnet_idx);

            out.push_str("\n[[probe.adjacencies]]\n");
            let _ = writeln!(out, "peer_id = {pid}");
            let _ = writeln!(out, "peer_name = \"{peer_name}\"");
            let _ = writeln!(out, "iface = \"{}\"", pri_link.iface);
            let _ = writeln!(out, "local_addr = \"10.{o2}.{o3}.1\"");
            let _ = writeln!(out, "remote_addr = \"10.{o2}.{o3}.2\"");
            let _ = writeln!(out, "configured_mtu = {pri_mtu}");
            out.push_str("capacity_mbps = 1000.0\n");
            if pri_underlay != "unknown" {
                let _ = writeln!(out, "underlay = \"{pri_underlay}\"");
            }
            if opts.backend != DataplaneKind::SrMpls {
                out.push_str("transport_mode = \"per-direction\"\n");
            }

            let total_group_len = members.len();
            let mut used_tx_names = std::collections::BTreeSet::from(["primary".to_string()]);
            for (extra_idx, (_, raw_name, underlay, link)) in
                members.into_iter().skip(1).take(3).enumerate()
            {
                let tx_id = (extra_idx + 2) as u8;
                let tx_name = if used_tx_names.insert(raw_name.clone()) {
                    raw_name
                } else {
                    format!("tx{tx_id}")
                };
                let mtu = clamp_wg_mtu(link.mtu);
                let (eo2, eo3) = alloc_subnet(&mut subnet_idx);
                out.push_str("\n[[probe.adjacencies.transports]]\n");
                let _ = writeln!(out, "id = {tx_id}");
                let _ = writeln!(out, "name = \"{tx_name}\"");
                let _ = writeln!(out, "iface = \"{}\"", link.iface);
                let _ = writeln!(out, "local_addr = \"10.{eo2}.{eo3}.1\"");
                let _ = writeln!(out, "remote_addr = \"10.{eo2}.{eo3}.2\"");
                let _ = writeln!(out, "configured_mtu = {mtu}");
                if underlay != "unknown" {
                    let _ = writeln!(out, "underlay = \"{underlay}\"");
                }
            }
            if total_group_len > 4 {
                let _ = writeln!(
                    out,
                    "# NOTE: peer '{peer_name}' had {total_group_len} matching WireGuard interfaces; truncated to max 4 transports per adjacency"
                );
            }
        }

        for link in single_links {
            let Some(pid) = alloc_peer_id(&mut next_peer_id) else {
                break;
            };
            let peer_name = sanitize_peer_name(&link.iface, pid);
            let mtu = clamp_wg_mtu(link.mtu);
            let (octet2, octet3) = alloc_subnet(&mut subnet_idx);

            out.push_str("\n[[probe.adjacencies]]\n");
            let _ = writeln!(out, "peer_id = {pid}");
            let _ = writeln!(out, "peer_name = \"{peer_name}\"");
            let _ = writeln!(out, "iface = \"{}\"", link.iface);
            let _ = writeln!(out, "local_addr = \"10.{octet2}.{octet3}.1\"");
            let _ = writeln!(out, "remote_addr = \"10.{octet2}.{octet3}.2\"");
            let _ = writeln!(out, "configured_mtu = {mtu}");
            out.push_str("capacity_mbps = 1000.0\n");
        }
    }

    out.push_str("\n# Add [[policies]] once adjacencies are verified in observe mode:\n");
    out.push_str("# [[policies]]\n");
    out.push_str("# name = \"to-peer2-c10\"\n");
    out.push_str("# endpoint = 2\n");
    out.push_str("# color = 10\n");
    out.push_str("# objective = \"min-latency\"\n");
    out.push_str("# dst_prefix = \"10.99.2.0/24\"\n");
    out.push_str("# table_id = 1010\n");

    // Hard guarantee: every generated file must pass native AgentConfig parsing and validation.
    let _ = AgentConfig::from_toml_str(&out)?;
    Ok(out)
}

/// Atomically creates a new config file with mode `0600` on Unix, refusing to overwrite existing files.
pub fn write_config_exclusive(path: &Path, content: &str) -> Result<(), String> {
    let mut oo = OpenOptions::new();
    oo.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600);
    }
    let mut file = oo.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "refusing to overwrite existing file '{}'; pick a new --out path or remove it first",
                path.display()
            )
        } else {
            format!("failed to create '{}': {e}", path.display())
        }
    })?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    let _ = file.sync_all();
    Ok(())
}

pub fn run_init(opts: &InitOptions) -> Result<(), String> {
    veer_common::validate_netns_name(&opts.netns, &[], false)?;
    let _ = NodeId::new(opts.node_id)?;

    let wg_links = {
        #[cfg(target_os = "linux")]
        {
            let ns_path = format!("/run/netns/{}", opts.netns);
            if opts.netns_explicit || Path::new(&ns_path).exists() {
                match discover_wg_links(&opts.netns) {
                    Ok(found) => found,
                    Err(e) => {
                        if e.contains("refusing netns") || e.contains("refusing reserved") {
                            return Err(e);
                        }
                        if opts.netns_explicit {
                            eprintln!(
                                "note: could not inspect wg-* links in netns '{}' ({e}); emitting template adjacencies",
                                opts.netns
                            );
                        }
                        Vec::new()
                    }
                }
            } else {
                Vec::new()
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            discover_wg_links(&opts.netns)?
        }
    };

    let psk_hex = generate_psk_hex()?;
    let rendered = render_starter_config(opts, &psk_hex, &wg_links)?;
    write_config_exclusive(&opts.out, &rendered)?;

    println!(
        "Wrote {} (mode 0600, execution_mode=observe, netns={}, backend={}, discovered_wg_links={})",
        opts.out.display(),
        opts.netns,
        opts.backend.as_str(),
        wg_links.len()
    );
    println!("Next steps:");
    println!("  1. veerd --config {} --check-config", opts.out.display());
    println!("  2. sudo veerctl doctor --config {}", opts.out.display());
    println!(
        "  3. sudo veerd --config {} --mode observe",
        opts.out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::ExecutionMode;

    fn temp_path(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        let _ = getrandom::getrandom(&mut rnd);
        let suffix: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        std::env::temp_dir().join(format!("veer-init-{tag}-{suffix}.toml"))
    }

    #[test]
    fn generated_starter_config_validates_and_defaults_to_observe() {
        let opts = InitOptions {
            out: PathBuf::from("/tmp/unused.toml"),
            ..InitOptions::default()
        };
        let psk = generate_psk_hex().unwrap();
        assert_eq!(psk.len(), 64);
        assert!(psk.bytes().all(|b| b.is_ascii_hexdigit()));

        let rendered = render_starter_config(&opts, &psk, &[]).unwrap();
        let parsed = AgentConfig::from_toml_str(&rendered).unwrap();
        assert_eq!(parsed.execution_mode, ExecutionMode::Observe);
        assert_eq!(parsed.default_backend, DataplaneKind::Srv6Usid);
        assert_eq!(parsed.route_proto, 199);
        assert_eq!(parsed.probe.netns, "srv6-lab");
        assert_eq!(parsed.probe.node_id.get(), 1);
        assert_eq!(parsed.probe.metrics_bind, "127.0.0.1:9186");
        assert!(!parsed.agent_write_enabled);
        assert!(!parsed.wg_write_enabled);
        assert!(parsed.allowed_custom_netns.is_empty());
        assert!(parsed.probe.adjacencies.is_empty());
    }

    #[test]
    fn custom_non_reserved_netns_populates_allowed_custom_netns_and_reserved_fails() {
        let psk = generate_psk_hex().unwrap();
        let custom_opts = InitOptions {
            out: PathBuf::from("/tmp/unused.toml"),
            netns: "corp-te1".to_string(),
            netns_explicit: true,
            node_id: 2,
            node_name: Some("edge-2".to_string()),
            metrics_bind: "127.0.0.1:9286".to_string(),
            backend: DataplaneKind::SrMpls,
            route_proto: 205,
        };
        let rendered = render_starter_config(&custom_opts, &psk, &[]).unwrap();
        let parsed = AgentConfig::from_toml_str(&rendered).unwrap();
        assert_eq!(parsed.probe.netns, "corp-te1");
        assert_eq!(parsed.allowed_custom_netns, vec!["corp-te1".to_string()]);
        assert_eq!(parsed.default_backend, DataplaneKind::SrMpls);
        assert_eq!(parsed.route_proto, 205);

        for reserved in ["root", "host", "default", "init", "prod-net"] {
            let bad = InitOptions {
                out: PathBuf::from("/tmp/unused.toml"),
                netns: reserved.to_string(),
                ..InitOptions::default()
            };
            assert!(
                render_starter_config(&bad, &psk, &[]).is_err(),
                "reserved netns '{reserved}' must be rejected"
            );
        }
    }

    #[test]
    fn discovered_wg_links_render_valid_adjacencies_skipping_self_node_id() {
        let psk = generate_psk_hex().unwrap();
        let opts = InitOptions {
            out: PathBuf::from("/tmp/unused.toml"),
            node_id: 2,
            ..InitOptions::default()
        };
        let links = vec![
            DiscoveredWgLink {
                iface: "wg-alpha".to_string(),
                mtu: 1420,
            },
            DiscoveredWgLink {
                iface: "wg-beta".to_string(),
                mtu: 99999, // clamped to 9000
            },
            DiscoveredWgLink {
                iface: "wg-zero".to_string(),
                mtu: 0, // fallback to 1420
            },
        ];
        let rendered = render_starter_config(&opts, &psk, &links).unwrap();
        let parsed = AgentConfig::from_toml_str(&rendered).unwrap();
        assert_eq!(parsed.probe.adjacencies.len(), 3);
        let ids: Vec<u16> = parsed
            .probe
            .adjacencies
            .iter()
            .map(|a| a.peer_id.get())
            .collect();
        assert_eq!(ids, vec![1, 3, 4], "must skip self node_id=2");
        assert_eq!(parsed.probe.adjacencies[0].peer_name, "alpha");
        assert_eq!(parsed.probe.adjacencies[0].configured_mtu, 1420);
        assert_eq!(parsed.probe.adjacencies[1].configured_mtu, 9000);
        assert_eq!(parsed.probe.adjacencies[2].configured_mtu, 1420);
    }

    #[test]
    fn discovered_wg_peer_tx_links_auto_group_into_multi_transport_adjacencies() {
        let psk = generate_psk_hex().unwrap();
        let opts = InitOptions {
            out: PathBuf::from("/tmp/unused.toml"),
            node_id: 1,
            ..InitOptions::default()
        };
        let links = vec![
            DiscoveredWgLink {
                iface: "wg-sjc-6".to_string(),
                mtu: 1400,
            },
            DiscoveredWgLink {
                iface: "wg-sjc-4".to_string(),
                mtu: 1420,
            },
            DiscoveredWgLink {
                iface: "wg-tyo".to_string(),
                mtu: 1420,
            },
        ];
        let rendered = render_starter_config(&opts, &psk, &links).unwrap();
        let parsed = AgentConfig::from_toml_str(&rendered).unwrap();
        assert_eq!(parsed.probe.adjacencies.len(), 2);
        let sjc = &parsed.probe.adjacencies[0];
        assert_eq!(sjc.peer_name, "sjc");
        assert_eq!(sjc.iface, "wg-sjc-4");
        assert_eq!(sjc.underlay, veer_common::UnderlayFamily::Ipv4);
        assert_eq!(sjc.transport_mode, veer_common::TransportMode::PerDirection);
        assert_eq!(sjc.transports.len(), 1);
        assert_eq!(sjc.transports[0].id.get(), 2);
        assert_eq!(sjc.transports[0].iface, "wg-sjc-6");
        assert_eq!(sjc.transports[0].configured_mtu, 1400);
        assert_eq!(
            sjc.transports[0].underlay,
            veer_common::UnderlayFamily::Ipv6
        );

        let tyo = &parsed.probe.adjacencies[1];
        assert_eq!(tyo.peer_name, "tyo");
        assert!(tyo.transports.is_empty());
        assert_eq!(tyo.transport_mode, veer_common::TransportMode::PrimaryOnly);
    }

    #[test]
    fn write_config_exclusive_refuses_overwrite_and_sets_0600_on_unix() {
        let path = temp_path("excl");
        let _ = std::fs::remove_file(&path);
        let psk = generate_psk_hex().unwrap();
        let opts = InitOptions {
            out: path.clone(),
            ..InitOptions::default()
        };
        let rendered = render_starter_config(&opts, &psk, &[]).unwrap();
        write_config_exclusive(&path, &rendered).unwrap();

        let err = write_config_exclusive(&path, &rendered).unwrap_err();
        assert!(
            err.contains("refusing to overwrite"),
            "unexpected overwrite error: {err}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "generated config must have 0600 permissions");
        }

        let loaded = AgentConfig::from_file(&path).unwrap();
        assert_eq!(loaded.execution_mode, ExecutionMode::Observe);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_init_args_validates_required_and_optional_flags() {
        assert!(parse_init_args(&[]).is_err());
        let opts = parse_init_args(&[
            "--out".to_string(),
            "/etc/veer/veerd.toml".to_string(),
            "--netns".to_string(),
            "srv6-lab-a".to_string(),
            "--node-id".to_string(),
            "3".to_string(),
            "--node-name".to_string(),
            "tokyo".to_string(),
            "--metrics-bind".to_string(),
            "127.0.0.1:9199".to_string(),
            "--backend".to_string(),
            "srv6-full".to_string(),
            "--route-proto".to_string(),
            "202".to_string(),
        ])
        .unwrap();
        assert_eq!(opts.out, PathBuf::from("/etc/veer/veerd.toml"));
        assert_eq!(opts.netns, "srv6-lab-a");
        assert!(opts.netns_explicit);
        assert_eq!(opts.node_id, 3);
        assert_eq!(opts.node_name.as_deref(), Some("tokyo"));
        assert_eq!(opts.metrics_bind, "127.0.0.1:9199");
        assert_eq!(opts.backend, DataplaneKind::Srv6Full);
        assert_eq!(opts.route_proto, 202);
        assert!(parse_init_args(&[
            "--out".to_string(),
            "a.toml".to_string(),
            "--bogus".to_string()
        ])
        .is_err());
    }
}
