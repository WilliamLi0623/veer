// SPDX-License-Identifier: MIT OR Apache-2.0
//! `veerctl mesh` fleet lifecycle CLI (`keygen`, `sign-registry`, `validate`, `plan`, `render`).
//! Zero `tokio` and zero `veerd` dependency.

use crate::estimate::{compute_estimate, EstimateOptions};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use veer_common::identity::{IdentityMode, RegistryNodeRecord, WireEpochMode};
use veer_common::scale::{assess as scale_assess, ScaleSeverity, DEFAULT_MAX_LSA_ORIGINS};
use veer_common::sid_space;
use veer_common::{encode_hex, parse_hex_32, AgentConfig, MeshRegistry, NodeId, NodeIdentity};

/// Returns `true` if `path` (or its nearest existing canonical ancestor) lies inside a Git
/// working tree (has any ancestor containing `.git`), preventing accidental key commits.
pub fn is_inside_git_repo(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut probe: Option<PathBuf> = None;
    for anc in abs.ancestors() {
        if anc.exists() {
            probe = Some(anc.canonicalize().unwrap_or_else(|_| anc.to_path_buf()));
            break;
        }
    }
    let start = probe.unwrap_or(abs);
    for anc in start.ancestors() {
        if anc.join(".git").exists() {
            return true;
        }
    }
    false
}

/// Generates a fresh 32-byte OS CSPRNG Ed25519 node seed at `out_path` (`0600`, no overwrite),
/// refusing paths inside a Git repository working tree. Returns `(ed25519_pk_hex, x25519_pk_hex)`.
pub fn generate_node_key(out_path: &Path) -> Result<(String, String), String> {
    if is_inside_git_repo(out_path) {
        return Err(format!(
            "refusing to write private key inside a Git repository working tree: {}",
            out_path.display()
        ));
    }
    if out_path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file: {}",
            out_path.display()
        ));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    let id = NodeIdentity::from_seed(seed)?;
    let mut seed_hex = format!("{}\n", encode_hex(&seed));
    seed.fill(0);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create parent dir {}: {e}", parent.display()))?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out_path)
        .map_err(|e| format!("create key file {}: {e}", out_path.display()))?;
    let wres = f.write_all(seed_hex.as_bytes());
    // Best-effort zeroize heap copy of seed hex (P2-15).
    unsafe {
        for b in seed_hex.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    wres.map_err(|e| format!("write key file {}: {e}", out_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync key file {}: {e}", out_path.display()))?;

    Ok((encode_hex(&id.ed25519_pk()), encode_hex(&id.x25519_pk())))
}

// ---- Declarative `mesh.toml` schema for `validate` / `plan` / `render` ----

fn def_netns() -> String {
    "srv6-lab".to_string()
}
fn def_usid_prefix() -> String {
    "fd7e:7e00".to_string()
}
fn def_full_prefix() -> String {
    "fd7e:7e0f".to_string()
}
fn def_service_func() -> u16 {
    0xD010
}
fn def_route_proto() -> u8 {
    199
}
fn def_probe_port() -> u16 {
    52010
}
fn def_identity_mode() -> IdentityMode {
    IdentityMode::Enforce
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSpec {
    pub generation: u64,
    pub mesh_admin_pk: String,
    #[serde(default = "def_netns")]
    pub netns: String,
    #[serde(default = "def_usid_prefix")]
    pub usid_prefix: String,
    #[serde(default = "def_full_prefix")]
    pub full_prefix: String,
    #[serde(default = "def_service_func")]
    pub service_func: u16,
    #[serde(default = "def_route_proto")]
    pub route_proto: u8,
    #[serde(default = "def_probe_port")]
    pub probe_port: u16,
    #[serde(default)]
    pub wire_epoch: WireEpochMode,
    #[serde(default = "def_identity_mode")]
    pub identity_mode: IdentityMode,
    #[serde(default)]
    pub has_flex_algos: bool,
    /// Optional mesh-level default for `usid_max_containers` (`1` for v0.6 fleets, `2` for v0.7+).
    #[serde(default)]
    pub usid_max_containers: Option<u8>,
    #[serde(default)]
    pub nodes: Vec<MeshNodeSpec>,
    #[serde(default)]
    pub links: Vec<MeshLinkSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MeshNodeSpec {
    pub node_id: u16,
    pub node_name: String,
    pub ed25519_pk: String,
    #[serde(default = "def_metrics_bind")]
    pub metrics_bind: String,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Optional per-node `usid_max_containers` override (`1` for v0.6 / unverified-kernel nodes).
    #[serde(default)]
    pub usid_max_containers: Option<u8>,
    #[serde(default)]
    pub revoked: bool,
}

fn def_metrics_bind() -> String {
    "127.0.0.1:9186".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MeshLinkSpec {
    pub a: u16,
    pub b: u16,
    pub iface_a: String,
    pub iface_b: String,
    pub addr_a: Ipv4Addr,
    pub addr_b: Ipv4Addr,
    pub mtu: u16,
    pub capacity_mbps: f64,
    #[serde(default = "def_transports")]
    pub transports: u8,
}

fn def_transports() -> u8 {
    1
}

impl MeshSpec {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read mesh {}: {e}", path.display()))?;
        basic_toml::from_str(&raw).map_err(|e| format!("parse mesh {}: {e}", path.display()))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshCheckFinding {
    pub id: String,
    pub severity: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshValidateReport {
    pub exit_code: i32,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub findings: Vec<MeshCheckFinding>,
}

/// Strict identifier guard preventing TOML injection or filename collisions (`P2-12`).
fn is_safe_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_toml_value(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'[' | b']')
        })
}

/// The `usid_max_containers` that `render` writes; `None` leaves the daemon default. `legacy-v2`
/// is a wire-epoch role, not a capability statement, so it never decides this.
fn declared_usid_max_containers(mesh: &MeshSpec, node: &MeshNodeSpec) -> Option<u8> {
    let single = node
        .roles
        .iter()
        .any(|r| r == "v0.6" || r == "single-container");
    node.usid_max_containers
        .or(single.then_some(1))
        .or(mesh.usid_max_containers)
}

fn render_node_toml_fragment(
    mesh: &MeshSpec,
    node: &MeshNodeSpec,
    psk_placeholder: &str,
) -> String {
    let mut s = format!(
        "execution_mode = \"observe\"\ndefault_backend = \"srv6-usid\"\nroute_proto = {}\nvrf_name = \"vrf-c10\"\nsr_dev = \"sr0\"\nusid_prefix = \"{}\"\nfull_prefix = \"{}\"\nservice_func = {}\n{}\n[probe]\nnode_id = {}\nnode_name = \"{}\"\nnetns = \"{}\"\nprobe_port = {}\nprobe_bind = \"0.0.0.0\"\nmetrics_bind = \"{}\"\npsk_hex = \"{}\"\nmax_nodes = {}\n\n[identity]\nmode = \"{}\"\nnode_key_path = \"/etc/veer/node.key\"\nregistry_path = \"/etc/veer/registry.toml\"\nmesh_admin_pk = \"{}\"\nwire_epoch = \"{}\"\n",
        mesh.route_proto,
        mesh.usid_prefix,
        mesh.full_prefix,
        mesh.service_func,
        declared_usid_max_containers(mesh, node)
            .map(|c| format!("usid_max_containers = {c}\n"))
            .unwrap_or_default(),
        node.node_id,
        node.node_name,
        mesh.netns,
        mesh.probe_port,
        node.metrics_bind,
        psk_placeholder,
        // Total, not active, count: links to revoked peers are still rendered as adjacencies.
        mesh.nodes.len().clamp(2, DEFAULT_MAX_LSA_ORIGINS),
        match mesh.identity_mode {
            IdentityMode::Off => "off",
            IdentityMode::Observe => "observe",
            IdentityMode::Enforce => "enforce",
        },
        mesh.mesh_admin_pk,
        match mesh.wire_epoch {
            WireEpochMode::V2 => "v2",
            WireEpochMode::Auto => "auto",
        },
    );
    let names: BTreeMap<u16, &str> = mesh
        .nodes
        .iter()
        .map(|n| (n.node_id, n.node_name.as_str()))
        .collect();
    for l in &mesh.links {
        let (peer, iface, loc, rem) = if l.a == node.node_id {
            (l.b, &l.iface_a, l.addr_a, l.addr_b)
        } else if l.b == node.node_id {
            (l.a, &l.iface_b, l.addr_b, l.addr_a)
        } else {
            continue;
        };
        let pname = names.get(&peer).copied().unwrap_or("peer");
        s.push_str(&format!(
            "\n[[probe.adjacencies]]\npeer_id = {peer}\npeer_name = \"{pname}\"\niface = \"{iface}\"\nlocal_addr = \"{loc}\"\nremote_addr = \"{rem}\"\nremote_port = {}\nconfigured_mtu = {}\ncapacity_mbps = {:.1}\n",
            mesh.probe_port, l.mtu, l.capacity_mbps
        ));
    }
    s
}

/// Validates a `mesh.toml` fleet definition (and optional rendered configs dir) across schema,
/// NodeId uniqueness & zones (F1/A1), Ed25519 key uniqueness & admin signature, `sid_space`,
/// adjacency symmetry & MTU tiers, and per-node `scale::assess`. Exit codes follow `doctor` (0/2/1).
pub fn validate_mesh(mesh: &MeshSpec, configs_dir: Option<&Path>) -> MeshValidateReport {
    let mut findings = Vec::new();
    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;

    let mut push = |id: &str, sev: &'static str, detail: String| {
        match sev {
            "pass" => pass += 1,
            "warn" => warn += 1,
            _ => fail += 1,
        }
        findings.push(MeshCheckFinding {
            id: id.to_string(),
            severity: sev,
            detail,
        });
    };

    // 1. Admin pubkey & netns
    let admin_pk = match parse_hex_32(&mesh.mesh_admin_pk) {
        Ok(pk) => {
            push(
                "admin_pk",
                "pass",
                "mesh_admin_pk is a valid 32 B Ed25519 hex key".into(),
            );
            Some(pk)
        }
        Err(e) => {
            push("admin_pk", "fail", format!("invalid mesh_admin_pk: {e}"));
            None
        }
    };

    // 2. sid_space check
    if (sid_space::L3_DECAP_MIN..=sid_space::L3_DECAP_MAX).contains(&mesh.service_func) {
        push(
            "sid_space",
            "pass",
            format!(
                "service_func 0x{:04x} inside L3 decap partition 0xD000..=0xD0FF",
                mesh.service_func
            ),
        );
    } else {
        push(
            "sid_space",
            "fail",
            format!(
                "service_func 0x{:04x} outside L3 decap partition 0xD000..=0xD0FF",
                mesh.service_func
            ),
        );
    }

    if !is_safe_ident(&mesh.netns, 32)
        || !is_safe_toml_value(&mesh.usid_prefix, 32)
        || !is_safe_toml_value(&mesh.full_prefix, 32)
    {
        push(
            "mesh_idents",
            "fail",
            "netns/usid_prefix/full_prefix contain unsafe or disallowed characters".into(),
        );
    }

    // `render` writes these into node configs, so each must be one `veerd` accepts.
    if let Some(bad) = std::iter::once(mesh.usid_max_containers)
        .chain(mesh.nodes.iter().map(|n| n.usid_max_containers))
        .flatten()
        .find(|c| !(1..=2).contains(c))
    {
        push(
            "usid_max_containers",
            "fail",
            format!("usid_max_containers {bad} out of range 1..=2"),
        );
    }

    // 3. NodeId uniqueness, zones (F1/A1), and key uniqueness
    let mut seen_ids = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_pks = BTreeSet::new();
    let mut node_ok = true;
    for n in &mesh.nodes {
        if !is_safe_ident(&n.node_name, 32) || !is_safe_toml_value(&n.metrics_bind, 64) {
            push(
                "node_ident",
                "fail",
                format!(
                    "node {} has invalid node_name or metrics_bind characters",
                    n.node_id
                ),
            );
            node_ok = false;
        }
        if NodeId::new(n.node_id).is_err() {
            push("node_id", "fail", format!("invalid node_id {}", n.node_id));
            node_ok = false;
        }
        if !seen_ids.insert(n.node_id) {
            push(
                "node_id_dup",
                "fail",
                format!("duplicate node_id {}", n.node_id),
            );
            node_ok = false;
        }
        if !seen_names.insert(n.node_name.as_str()) {
            push(
                "node_name_dup",
                "fail",
                format!("duplicate node_name '{}'", n.node_name),
            );
            node_ok = false;
        }
        match parse_hex_32(&n.ed25519_pk) {
            Ok(pk) => {
                if !seen_pks.insert(pk) {
                    push(
                        "key_dup",
                        "fail",
                        format!("duplicate ed25519_pk on node {}", n.node_id),
                    );
                    node_ok = false;
                }
            }
            Err(e) => {
                push(
                    "key_fmt",
                    "fail",
                    format!("node {} bad ed25519_pk: {e}", n.node_id),
                );
                node_ok = false;
            }
        }
        if mesh.has_flex_algos && n.node_id > sid_space::FLEX_PEER_ID_MAX {
            push(
                "flex_zone",
                "fail",
                format!("node {} exceeds Flex-Algo uA peer limit 0x0FFF", n.node_id),
            );
            node_ok = false;
        }
    }
    let active = mesh.nodes.iter().filter(|n| !n.revoked).count();
    if active > DEFAULT_MAX_LSA_ORIGINS {
        push(
            "mesh_size",
            "fail",
            format!(
                "mesh has {active} active nodes; veerd supports at most {DEFAULT_MAX_LSA_ORIGINS}"
            ),
        );
    }
    if node_ok && !mesh.nodes.is_empty() {
        push(
            "nodes_and_keys",
            "pass",
            format!(
                "{} nodes have unique NodeIds and valid unique Ed25519 keys",
                mesh.nodes.len()
            ),
        );
    }

    // 4. Link symmetry, endpoints, transports, and MTU tiers
    let mut seen_pairs = BTreeSet::new();
    let mut links_ok = true;
    for l in &mesh.links {
        if !is_safe_ident(&l.iface_a, 15) || !is_safe_ident(&l.iface_b, 15) {
            push(
                "link_iface",
                "fail",
                format!("link {}<->{} has invalid iface name", l.a, l.b),
            );
            links_ok = false;
        }
        if l.a == l.b || !seen_ids.contains(&l.a) || !seen_ids.contains(&l.b) {
            push(
                "link_endpoints",
                "fail",
                format!("invalid link endpoints {} <-> {}", l.a, l.b),
            );
            links_ok = false;
            continue;
        }
        let pair = (l.a.min(l.b), l.a.max(l.b));
        if !seen_pairs.insert(pair) {
            push(
                "link_dup",
                "fail",
                format!("duplicate link {} <-> {}", pair.0, pair.1),
            );
            links_ok = false;
        }
        if !(1280..=9000).contains(&l.mtu) {
            push(
                "link_mtu",
                "fail",
                format!("link {}<->{} mtu {} out of 1280..=9000", l.a, l.b, l.mtu),
            );
            links_ok = false;
        } else if l.mtu < 1320 {
            push(
                "link_mtu_tight",
                "warn",
                format!(
                    "link {}<->{} mtu {} leaves inner payload < 1280 B under 40 B SRv6 encap",
                    l.a, l.b, l.mtu
                ),
            );
        }
        if !(1..=4).contains(&l.transports) {
            push(
                "link_tx",
                "fail",
                format!(
                    "link {}<->{} transports {} out of 1..=4",
                    l.a, l.b, l.transports
                ),
            );
            links_ok = false;
        }
    }
    if links_ok {
        push(
            "links_and_mtu",
            "pass",
            format!("{} symmetric links validated", mesh.links.len()),
        );
    }

    // 5. Per-node scale::assess using synthetic placeholder PSK
    let dummy_psk = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let mut scale_fails = 0usize;
    let mut scale_warns = 0usize;
    for n in &mesh.nodes {
        if n.revoked {
            continue;
        }
        let toml_str = render_node_toml_fragment(mesh, n, dummy_psk);
        match AgentConfig::from_toml_str(&toml_str) {
            Ok(cfg) => {
                let rep = scale_assess(&cfg);
                for f in rep.findings {
                    match f.severity {
                        ScaleSeverity::Fail => {
                            scale_fails += 1;
                            push(&format!("scale_{}_{}", n.node_id, f.id), "fail", f.detail);
                        }
                        ScaleSeverity::Warn => {
                            scale_warns += 1;
                            push(&format!("scale_{}_{}", n.node_id, f.id), "warn", f.detail);
                        }
                        ScaleSeverity::Info => {}
                    }
                }
            }
            Err(e) => {
                scale_fails += 1;
                push(&format!("node_cfg_{}", n.node_id), "fail", e);
            }
        }
    }
    if scale_fails == 0 && scale_warns == 0 && !mesh.nodes.is_empty() {
        push(
            "scale_assess",
            "pass",
            "all active nodes passed per-node scale::assess".into(),
        );
    }

    // 6. Optional rendered `--configs <dir>`: verify signed `registry.toml` admin signature if present.
    if let Some(dir) = configs_dir {
        let reg_path = dir.join("registry.toml");
        if reg_path.exists() {
            match (admin_pk, MeshRegistry::from_file(&reg_path)) {
                (Some(apk), Ok(reg)) => match reg.verify_admin_sig(&apk) {
                    Ok(()) => push(
                        "registry_sig",
                        "pass",
                        format!(
                            "verified registry.toml generation={} ({} nodes)",
                            reg.generation,
                            reg.nodes.len()
                        ),
                    ),
                    Err(e) => push("registry_sig", "fail", e),
                },
                (_, Err(e)) => push("registry_sig", "fail", e),
                (None, _) => {}
            }
        } else {
            push(
                "registry_sig",
                "warn",
                format!("no registry.toml found in {}", dir.display()),
            );
        }
    }

    let exit_code = if fail > 0 {
        1
    } else if warn > 0 {
        2
    } else {
        0
    };
    MeshValidateReport {
        exit_code,
        pass,
        warn,
        fail,
        findings,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshPlanReport {
    pub old_generation: u64,
    pub new_generation: u64,
    pub added_nodes: Vec<u16>,
    pub removed_nodes: Vec<u16>,
    pub revoked_nodes: Vec<u16>,
    pub rotated_keys: Vec<u16>,
    pub added_links: Vec<(u16, u16)>,
    pub removed_links: Vec<(u16, u16)>,
    pub predicted_epoch_transition: String,
    pub predicted_mc_transition: String,
    pub old_est_monthly_tx_gb: f64,
    pub new_est_monthly_tx_gb: f64,
    pub delta_monthly_tx_gb: f64,
    pub warnings: Vec<String>,
    pub rollout_steps: Vec<String>,
}

/// Computes fleet diffs, staged rollout order, predicted E3 epoch transition, and `estimate` deltas.
/// Errors if `new.generation <= old.generation` so operators never generate a registry rejected
/// by `SIGHUP` anti-rollback (`W5 #6`).
pub fn plan_mesh_change(old: &MeshSpec, new: &MeshSpec) -> Result<MeshPlanReport, String> {
    if new.generation <= old.generation {
        return Err(format!(
            "new mesh generation ({}) must be strictly greater than old generation ({}) to pass registry anti-rollback",
            new.generation, old.generation
        ));
    }
    let old_map: BTreeMap<u16, &MeshNodeSpec> = old.nodes.iter().map(|n| (n.node_id, n)).collect();
    let new_map: BTreeMap<u16, &MeshNodeSpec> = new.nodes.iter().map(|n| (n.node_id, n)).collect();

    let mut added_nodes = Vec::new();
    let mut removed_nodes = Vec::new();
    let mut revoked_nodes = Vec::new();
    let mut rotated_keys = Vec::new();

    for (&id, nn) in &new_map {
        match old_map.get(&id) {
            None => added_nodes.push(id),
            Some(on) => {
                if !on.revoked && nn.revoked {
                    revoked_nodes.push(id);
                }
                if on.ed25519_pk != nn.ed25519_pk {
                    rotated_keys.push(id);
                }
            }
        }
    }
    for &id in old_map.keys() {
        if !new_map.contains_key(&id) {
            removed_nodes.push(id);
        }
    }

    let link_set = |m: &MeshSpec| -> BTreeSet<(u16, u16)> {
        m.links
            .iter()
            .map(|l| (l.a.min(l.b), l.a.max(l.b)))
            .collect()
    };
    let old_links = link_set(old);
    let new_links = link_set(new);
    let added_links: Vec<(u16, u16)> = new_links.difference(&old_links).copied().collect();
    let removed_links: Vec<(u16, u16)> = old_links.difference(&new_links).copied().collect();

    let epoch_of = |m: &MeshSpec| -> &'static str {
        if m.identity_mode != IdentityMode::Off && m.wire_epoch == WireEpochMode::Auto {
            "v3"
        } else {
            "v2"
        }
    };
    let predicted_epoch_transition = match (epoch_of(old), epoch_of(new)) {
        ("v2", "v3") => "v2 -> v3 (after 3 * lsa_ttl_s continuous V3_READY hold)".to_string(),
        ("v3", "v2") => "v3 -> v2 (immediate on first LSA refresh)".to_string(),
        (e, _) => format!("steady {e}"),
    };

    // Wave 5 PR 11: Detect when upgrading the last single-container (v0.6 / c=1) node flips the
    // mesh-wide CAP16_MULTI_CONTAINER gate from c=1 (max_hops=5) to c=2 (max_hops=11).
    let mesh_supports_c2 = |m: &MeshSpec| -> bool {
        if epoch_of(m) != "v3" {
            return false;
        }
        let active: Vec<&MeshNodeSpec> = m.nodes.iter().filter(|n| !n.revoked).collect();
        if active.is_empty() {
            return false;
        }
        active.iter().all(|n| {
            // Without a node value, a `legacy-v2` node is predicted as still too old for c=2.
            let assumed_old =
                n.usid_max_containers.is_none() && n.roles.iter().any(|r| r == "legacy-v2");
            !assumed_old && declared_usid_max_containers(m, n).unwrap_or(2) >= 2
        })
    };
    let old_c2 = mesh_supports_c2(old);
    let new_c2 = mesh_supports_c2(new);
    let mut warnings = Vec::new();
    let predicted_mc_transition = match (old_c2, new_c2) {
        (false, true) => {
            let warn = "WARNING: upgrading the last single-container node flips mesh-wide CAP16_MULTI_CONTAINER from c=1 (max_hops=5) to c=2 (max_hops=11, +24 B SRH on 6..11-hop paths); verify underlay MTU headroom before final node rollout".to_string();
            warnings.push(warn);
            "c=1 -> c=2 (max_hops 5 -> 11; mesh-wide CAP16_MULTI_CONTAINER activates)".to_string()
        }
        (true, false) => {
            "c=2 -> c=1 (max_hops 11 -> 5; mesh-wide CAP16_MULTI_CONTAINER disarms)".to_string()
        }
        (true, true) => "steady c=2 (max_hops=11)".to_string(),
        (false, false) => "steady c=1 (max_hops=5)".to_string(),
    };

    let est_gb = |m: &MeshSpec| -> Result<f64, String> {
        let n = m.nodes.iter().filter(|x| !x.revoked).count().max(2);
        let deg = (m.links.len() * 2)
            .checked_div(n)
            .map(|d| d.max(1).min(n.saturating_sub(1).max(1)))
            .unwrap_or(1);
        let we = if m.identity_mode != IdentityMode::Off && m.wire_epoch == WireEpochMode::Auto {
            crate::estimate::WireEpochArg::V3
        } else {
            crate::estimate::WireEpochArg::V2
        };
        let rep = compute_estimate(&EstimateOptions {
            nodes: Some(n),
            degree: Some(deg),
            wire_epoch: Some(we),
            ..Default::default()
        })?;
        Ok(rep.totals.monthly_tx_gb)
    };
    let old_gb = est_gb(old)?;
    let new_gb = est_gb(new)?;

    let mut rollout_steps = Vec::new();
    rollout_steps.push(format!(
        "1. Distribute signed registry.toml (generation {}) to all active nodes and trigger live hot-reload (`systemctl reload veerd` / SIGHUP)",
        new.generation.saturating_add(1)
    ));
    if !added_nodes.is_empty() || !rotated_keys.is_empty() {
        rollout_steps.push(format!(
            "2. Provision/reload added {:?} and rotated {:?} nodes in execution_mode=\"observe\" first",
            added_nodes, rotated_keys
        ));
    }
    rollout_steps.push(format!(
        "3. Verify wire epoch convergence: {predicted_epoch_transition}"
    ));
    if !revoked_nodes.is_empty() || !removed_nodes.is_empty() {
        rollout_steps.push(format!(
            "4. Drain and decommission revoked {:?} / removed {:?} nodes after verifying te_identity_verify_total",
            revoked_nodes, removed_nodes
        ));
    }
    let mut pq_affected: Vec<u16> = revoked_nodes
        .iter()
        .chain(rotated_keys.iter())
        .copied()
        .collect();
    pq_affected.sort_unstable();
    pq_affected.dedup();
    for nid in pq_affected {
        rollout_steps.push(format!(
            "PQ PSK (node {nid}): rotation with node {nid} halts; remove its WG peer on neighbors"
        ));
    }

    for w in &warnings {
        rollout_steps.push(w.clone());
    }

    Ok(MeshPlanReport {
        old_generation: old.generation,
        new_generation: new.generation,
        added_nodes,
        removed_nodes,
        revoked_nodes,
        rotated_keys,
        added_links,
        removed_links,
        predicted_epoch_transition,
        predicted_mc_transition,
        old_est_monthly_tx_gb: old_gb,
        new_est_monthly_tx_gb: new_gb,
        delta_monthly_tx_gb: new_gb - old_gb,
        warnings,
        rollout_steps,
    })
}

/// Renders signed `registry.toml` (`generation + 1`) and per-node `veerd.toml` fragments ONLY
/// inside `out_dir`. Refuses to emit any private key material (hard-checked against admin seed).
pub fn render_mesh(
    mesh: &MeshSpec,
    admin_key_path: &Path,
    out_dir: &Path,
) -> Result<usize, String> {
    let val = validate_mesh(mesh, None);
    if val.fail > 0 {
        return Err(format!(
            "mesh validation failed with {} error(s); run `veerctl mesh validate` first",
            val.fail
        ));
    }
    let admin = NodeIdentity::load_seed_file(admin_key_path)?;
    let expected_admin_pk = parse_hex_32(&mesh.mesh_admin_pk)?;
    if admin.ed25519_pk() != expected_admin_pk {
        return Err("admin key public key does not match mesh.mesh_admin_pk".to_string());
    }
    let raw_admin_secret = std::fs::read_to_string(admin_key_path)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("create output dir {}: {e}", out_dir.display()))?;

    let mut reg = MeshRegistry {
        generation: mesh.generation.saturating_add(1),
        admin_sig: String::new(),
        nodes: mesh
            .nodes
            .iter()
            .map(|n| RegistryNodeRecord {
                node_id: n.node_id,
                ed25519_pk: n.ed25519_pk.clone(),
                roles: n.roles.clone(),
                revoked: n.revoked,
            })
            .collect(),
    };
    reg.sign_with_admin_identity(&admin)?;
    let reg_toml = reg.to_toml_string()?;
    if !raw_admin_secret.is_empty() && reg_toml.to_ascii_lowercase().contains(&raw_admin_secret) {
        return Err(
            "internal guard: refusing to emit private key material in registry.toml".into(),
        );
    }
    std::fs::write(out_dir.join("registry.toml"), &reg_toml)
        .map_err(|e| format!("write registry.toml: {e}"))?;

    let mut written = 1usize;
    let mut written_names = BTreeSet::new();
    for n in &mesh.nodes {
        if n.revoked {
            continue;
        }
        if !is_safe_ident(&n.node_name, 32) {
            return Err(format!(
                "node {} has unsafe node_name '{}'",
                n.node_id, n.node_name
            ));
        }
        let safe_name = n.node_name.clone();
        if !written_names.insert(safe_name.clone()) {
            return Err(format!(
                "duplicate rendered filename for node_name '{safe_name}'"
            ));
        }
        let body = render_node_toml_fragment(mesh, n, "<64_HEX_CHAR_PSK>");
        if !raw_admin_secret.is_empty() && body.to_ascii_lowercase().contains(&raw_admin_secret) {
            return Err(
                "internal guard: refusing to emit private key material in node config".into(),
            );
        }
        std::fs::write(out_dir.join(format!("{safe_name}.veerd.toml")), body)
            .map_err(|e| format!("write {safe_name}.veerd.toml: {e}"))?;
        written += 1;
    }
    Ok(written)
}

fn take_arg<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == flag {
            return Ok(Some(
                args.get(i + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?
                    .as_str(),
            ));
        }
        i += 1;
    }
    Ok(None)
}

pub fn run_mesh_cli(args: &[String]) -> Result<i32, String> {
    let sub = args.first().map(String::as_str).unwrap_or("--help");
    match sub {
        "keygen" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                println!("veerctl mesh keygen --out <path>");
                return Ok(0);
            }
            let out = take_arg(args, "--out")?
                .or(take_arg(args, "-o")?)
                .ok_or_else(|| "missing required --out <path>".to_string())?;
            let out_path = Path::new(out);
            let (ed_pk, x_pk) = generate_node_key(out_path)?;
            println!("wrote 0600 Ed25519 seed to {}", out_path.display());
            println!("ed25519_pk = \"{ed_pk}\"");
            println!("x25519_pk  = \"{x_pk}\"");
            Ok(0)
        }
        "sign-registry" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                println!("veerctl mesh sign-registry --admin-key <path> --in <registry.toml> --out <registry.toml>");
                return Ok(0);
            }
            let ak = Path::new(
                take_arg(args, "--admin-key")?
                    .ok_or_else(|| "missing required --admin-key <path>".to_string())?,
            );
            let inp = Path::new(
                take_arg(args, "--in")?
                    .ok_or_else(|| "missing required --in <path>".to_string())?,
            );
            let outp = Path::new(
                take_arg(args, "--out")?
                    .or(take_arg(args, "-o")?)
                    .ok_or_else(|| "missing required --out <path>".to_string())?,
            );
            let admin = NodeIdentity::load_seed_file(ak)?;
            let mut reg = MeshRegistry::from_file(inp)?;
            reg.sign_with_admin_identity(&admin)?;
            std::fs::write(outp, reg.to_toml_string()?)
                .map_err(|e| format!("write signed registry {}: {e}", outp.display()))?;
            println!(
                "signed registry generation={} nodes={} mesh_admin_pk={}",
                reg.generation,
                reg.nodes.len(),
                encode_hex(&admin.ed25519_pk())
            );
            Ok(0)
        }
        "validate" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                println!("veerctl mesh validate --mesh <mesh.toml> [--configs <dir>] [--json]");
                return Ok(0);
            }
            let mesh_p = Path::new(
                take_arg(args, "--mesh")?
                    .ok_or_else(|| "missing required --mesh <mesh.toml>".to_string())?,
            );
            let cfgs = take_arg(args, "--configs")?.map(Path::new);
            let json = args.iter().any(|a| a == "--json");
            let spec = MeshSpec::from_file(mesh_p)?;
            let rep = validate_mesh(&spec, cfgs);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?);
            } else {
                for f in &rep.findings {
                    println!("[{}] {}: {}", f.severity.to_uppercase(), f.id, f.detail);
                }
                println!(
                    "Summary: {} pass, {} warn, {} fail (exit={})",
                    rep.pass, rep.warn, rep.fail, rep.exit_code
                );
            }
            Ok(rep.exit_code)
        }
        "plan" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                println!("veerctl mesh plan --mesh <new.toml> --from <old.toml> [--json]");
                return Ok(0);
            }
            let new_p = Path::new(
                take_arg(args, "--mesh")?
                    .ok_or_else(|| "missing required --mesh <new.toml>".to_string())?,
            );
            let old_p = Path::new(
                take_arg(args, "--from")?
                    .ok_or_else(|| "missing required --from <old.toml>".to_string())?,
            );
            let json = args.iter().any(|a| a == "--json");
            let old_spec = MeshSpec::from_file(old_p)?;
            let new_spec = MeshSpec::from_file(new_p)?;
            let rep = plan_mesh_change(&old_spec, &new_spec)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?);
            } else {
                println!(
                    "Mesh plan gen {} -> {} | epoch: {} | containers: {}",
                    rep.old_generation,
                    rep.new_generation,
                    rep.predicted_epoch_transition,
                    rep.predicted_mc_transition
                );
                for w in &rep.warnings {
                    println!("  {w}");
                }
                println!(
                    "  nodes: +{:?} -{:?} revoked={:?} rotated={:?}",
                    rep.added_nodes, rep.removed_nodes, rep.revoked_nodes, rep.rotated_keys
                );
                println!("  links: +{:?} -{:?}", rep.added_links, rep.removed_links);
                println!(
                    "  est monthly TX/node: {:.2} -> {:.2} GB (delta {:+.2} GB)",
                    rep.old_est_monthly_tx_gb, rep.new_est_monthly_tx_gb, rep.delta_monthly_tx_gb
                );
                for step in &rep.rollout_steps {
                    println!("  {step}");
                }
            }
            Ok(0)
        }
        "render" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                println!("veerctl mesh render --mesh <mesh.toml> --admin-key <path> --out <dir>");
                return Ok(0);
            }
            let mesh_p = Path::new(
                take_arg(args, "--mesh")?
                    .ok_or_else(|| "missing required --mesh <mesh.toml>".to_string())?,
            );
            let ak = Path::new(
                take_arg(args, "--admin-key")?
                    .ok_or_else(|| "missing required --admin-key <path>".to_string())?,
            );
            let out_d = Path::new(
                take_arg(args, "--out")?
                    .or(take_arg(args, "-o")?)
                    .ok_or_else(|| "missing required --out <dir>".to_string())?,
            );
            let spec = MeshSpec::from_file(mesh_p)?;
            let n_files = render_mesh(&spec, ak, out_d)?;
            println!(
                "rendered {n_files} files (registry generation={} + node configs) to {}",
                spec.generation.saturating_add(1),
                out_d.display()
            );
            Ok(0)
        }
        "-h" | "--help" | "help" => {
            println!("veerctl mesh <keygen|sign-registry|validate|plan|render>");
            println!("  keygen --out <path>                                        Generate 0600 Ed25519/X25519 seed");
            println!("  sign-registry --admin-key <k> --in <reg> --out <reg>       Sign registry.toml with admin key");
            println!("  validate --mesh <mesh.toml> [--configs <dir>] [--json]     Validate mesh schema, keys, sid_space & scale");
            println!("  plan --mesh <new.toml> --from <old.toml> [--json]          Diff fleet, rollout order, epoch & TX delta");
            println!("  render --mesh <mesh.toml> --admin-key <k> --out <dir>      Render signed registry + node configs (no private keys)");
            Ok(0)
        }
        other => Err(format!(
            "unknown mesh subcommand '{other}' (expected: keygen, sign-registry, validate, plan, render)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sample_mesh(admin_pk: &str, pk1: &str, pk2: &str) -> MeshSpec {
        MeshSpec {
            generation: 1,
            mesh_admin_pk: admin_pk.to_string(),
            netns: "srv6-lab".to_string(),
            usid_prefix: "fd7e:7e00".to_string(),
            full_prefix: "fd7e:7e0f".to_string(),
            service_func: 0xD010,
            route_proto: 199,
            probe_port: 52010,
            wire_epoch: WireEpochMode::Auto,
            identity_mode: IdentityMode::Enforce,
            has_flex_algos: false,
            usid_max_containers: None,
            nodes: vec![
                MeshNodeSpec {
                    node_id: 1,
                    node_name: "node-a".into(),
                    ed25519_pk: pk1.into(),
                    metrics_bind: "127.0.0.1:19186".into(),
                    roles: vec!["core".into()],
                    usid_max_containers: None,
                    revoked: false,
                },
                MeshNodeSpec {
                    node_id: 2,
                    node_name: "node-b".into(),
                    ed25519_pk: pk2.into(),
                    metrics_bind: "127.0.0.1:19187".into(),
                    roles: vec!["node".into()],
                    usid_max_containers: None,
                    revoked: false,
                },
            ],
            links: vec![MeshLinkSpec {
                a: 1,
                b: 2,
                iface_a: "wg-b".into(),
                iface_b: "wg-a".into(),
                addr_a: Ipv4Addr::new(10, 98, 12, 1),
                addr_b: Ipv4Addr::new(10, 98, 12, 2),
                mtu: 1420,
                capacity_mbps: 1000.0,
                transports: 1,
            }],
        }
    }

    #[test]
    fn mesh_keygen_writes_valid_seed_and_refuses_overwrite_and_repo_tree() {
        let in_repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("should-never-exist.key");
        assert!(is_inside_git_repo(&in_repo));
        assert!(generate_node_key(&in_repo).is_err());
        assert!(!in_repo.exists());

        let uniq = format!(
            "veer-test-keygen-{}-{}.key",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let out = std::env::temp_dir().join(&uniq);
        if is_inside_git_repo(&out) {
            return;
        }
        let (ed_pk, x_pk) = generate_node_key(&out).unwrap();
        assert_eq!(ed_pk.len(), 64);
        assert_eq!(x_pk.len(), 64);
        assert!(generate_node_key(&out).is_err());
        let loaded = NodeIdentity::load_seed_file(&out).unwrap();
        assert_eq!(encode_hex(&loaded.ed25519_pk()), ed_pk);
        assert_eq!(encode_hex(&loaded.x25519_pk()), x_pk);

        let admin_path = std::env::temp_dir().join(format!("{uniq}.admin.key"));
        let reg_in = std::env::temp_dir().join(format!("{uniq}.reg.in.toml"));
        let reg_out = std::env::temp_dir().join(format!("{uniq}.reg.out.toml"));
        let (admin_pk, _) = generate_node_key(&admin_path).unwrap();
        std::fs::write(
            &reg_in,
            format!(
                "generation = 1\nadmin_sig = \"\"\n\n[[nodes]]\nnode_id = 1\ned25519_pk = \"{ed_pk}\"\nroles = [\"node\"]\nrevoked = false\n"
            ),
        )
        .unwrap();
        let rc = run_mesh_cli(&[
            "sign-registry".into(),
            "--admin-key".into(),
            admin_path.to_string_lossy().into_owned(),
            "--in".into(),
            reg_in.to_string_lossy().into_owned(),
            "--out".into(),
            reg_out.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(rc, 0);
        let signed = MeshRegistry::from_file(&reg_out).unwrap();
        signed
            .verify_admin_sig(&parse_hex_32(&admin_pk).unwrap())
            .unwrap();
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&admin_path);
        let _ = std::fs::remove_file(&reg_in);
        let _ = std::fs::remove_file(&reg_out);
    }

    #[test]
    fn mesh_validate_plan_render_golden_and_never_writes_key_material() {
        let uniq = format!(
            "veer-mesh-vpr-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(&uniq);
        if is_inside_git_repo(&dir) {
            return;
        }
        std::fs::create_dir_all(&dir).unwrap();
        let admin_key = dir.join("admin.key");
        let (admin_pk, _) = generate_node_key(&admin_key).unwrap();
        let admin_secret_hex = std::fs::read_to_string(&admin_key)
            .unwrap()
            .trim()
            .to_string();
        let pk1 = encode_hex(&NodeIdentity::from_seed([0x11; 32]).unwrap().ed25519_pk());
        let pk2 = encode_hex(&NodeIdentity::from_seed([0x22; 32]).unwrap().ed25519_pk());
        let pk3 = encode_hex(&NodeIdentity::from_seed([0x33; 32]).unwrap().ed25519_pk());

        // 1) Golden validate PASS (exit 0)
        let mut old_mesh = mk_sample_mesh(&admin_pk, &pk1, &pk2);
        old_mesh.wire_epoch = WireEpochMode::V2;
        let v_ok = validate_mesh(&old_mesh, None);
        assert_eq!(
            v_ok.exit_code, 0,
            "unexpected findings: {:?}",
            v_ok.findings
        );

        // 2) Duplicate key + bad sid_space FAIL (exit 1)
        let mut bad = old_mesh.clone();
        bad.service_func = 0xF801; // collides with v0.7 DX2
        bad.nodes[1].ed25519_pk = pk1.clone();
        let v_bad = validate_mesh(&bad, None);
        assert_eq!(v_bad.exit_code, 1);
        assert!(v_bad
            .findings
            .iter()
            .any(|f| f.id == "sid_space" && f.severity == "fail"));
        assert!(v_bad
            .findings
            .iter()
            .any(|f| f.id == "key_dup" && f.severity == "fail"));

        // 3) Plan: error if generation did not increase (W5 #6), then succeed with bumped generation.
        let mut new_mesh = old_mesh.clone();
        new_mesh.wire_epoch = WireEpochMode::Auto;
        assert!(
            plan_mesh_change(&old_mesh, &new_mesh).is_err(),
            "plan_mesh_change must reject unchanged generation"
        );
        new_mesh.generation = old_mesh.generation + 1;
        new_mesh.nodes.push(MeshNodeSpec {
            node_id: 3,
            node_name: "node-c".into(),
            ed25519_pk: pk3,
            metrics_bind: "127.0.0.1:19188".into(),
            roles: vec!["node".into()],
            usid_max_containers: None,
            revoked: false,
        });
        new_mesh.links.push(MeshLinkSpec {
            a: 2,
            b: 3,
            iface_a: "wg-c".into(),
            iface_b: "wg-b".into(),
            addr_a: Ipv4Addr::new(10, 98, 23, 1),
            addr_b: Ipv4Addr::new(10, 98, 23, 2),
            mtu: 1420,
            capacity_mbps: 1000.0,
            transports: 1,
        });
        let plan = plan_mesh_change(&old_mesh, &new_mesh).unwrap();
        assert_eq!(plan.added_nodes, vec![3]);
        assert_eq!(plan.added_links, vec![(2, 3)]);
        assert!(plan.predicted_epoch_transition.contains("v2 -> v3"));

        // Verify PQ PSK rollout step emitted for revoked & re-keyed nodes (W5 #6).
        let mut rev_mesh = new_mesh.clone();
        rev_mesh.generation = new_mesh.generation + 1;
        rev_mesh.nodes[1].revoked = true;
        let rev_plan = plan_mesh_change(&new_mesh, &rev_mesh).unwrap();
        assert_eq!(rev_plan.revoked_nodes, vec![2]);
        assert!(
            rev_plan
                .rollout_steps
                .iter()
                .any(|s| s.contains("rotation with node 2 halts; remove its WG peer on neighbors")),
            "missing PQ PSK revocation step: {:?}",
            rev_plan.rollout_steps
        );

        // Wave 5 PR 11: Upgrading the last single-container (v0.6) node flips the mesh to c=2
        // and emits an explicit operator warning in `veerctl mesh plan`.
        let mut old_mixed = new_mesh.clone();
        old_mixed.generation = 2;
        old_mixed.nodes[0].usid_max_containers = Some(1);
        let mut new_all_v07 = new_mesh.clone();
        new_all_v07.generation = 3;
        new_all_v07.nodes[0].usid_max_containers = Some(2);
        let mc_plan = plan_mesh_change(&old_mixed, &new_all_v07).unwrap();
        assert!(mc_plan.predicted_mc_transition.contains("c=1 -> c=2"));
        assert!(
            mc_plan
                .warnings
                .iter()
                .any(|w| w.contains("CAP16_MULTI_CONTAINER") && w.contains("c=2")),
            "expected c=1 -> c=2 flip warning, got {:?}",
            mc_plan.warnings
        );

        // 4) Render: writes ONLY to out_dir, bumps generation + 1, valid admin sig, ZERO private key material!
        let out_dir = dir.join("rendered");
        let n_written = render_mesh(&new_mesh, &admin_key, &out_dir).unwrap();
        assert_eq!(n_written, 4); // registry.toml + 3 node configs
        let reg = MeshRegistry::from_file(&out_dir.join("registry.toml")).unwrap();
        assert_eq!(reg.generation, 3);
        reg.verify_admin_sig(&parse_hex_32(&admin_pk).unwrap())
            .unwrap();
        let v_with_cfgs = validate_mesh(&new_mesh, Some(&out_dir));
        assert_eq!(
            v_with_cfgs.exit_code, 0,
            "rendered validate findings: {:?}",
            v_with_cfgs.findings
        );
        for entry in std::fs::read_dir(&out_dir).unwrap() {
            let p = entry.unwrap().path();
            let txt = std::fs::read_to_string(&p).unwrap();
            assert!(
                !txt.contains(&admin_secret_hex),
                "admin seed leaked into {}",
                p.display()
            );
            assert!(
                !txt.contains("PRIVATE KEY"),
                "private key marker leaked into {}",
                p.display()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A chain of `total` nodes, the last `revoked` of them revoked.
    fn mk_chain_mesh(admin_pk: &str, total: u16, revoked: u16) -> MeshSpec {
        let mut mesh = mk_sample_mesh(admin_pk, "", "");
        mesh.nodes = (1..=total)
            .map(|i| {
                let mut seed = [7u8; 32];
                seed[..2].copy_from_slice(&i.to_be_bytes());
                MeshNodeSpec {
                    node_id: i,
                    node_name: format!("n{i}"),
                    ed25519_pk: encode_hex(&NodeIdentity::from_seed(seed).unwrap().ed25519_pk()),
                    metrics_bind: "127.0.0.1:19186".into(),
                    roles: vec!["node".into()],
                    usid_max_containers: None,
                    revoked: i > total - revoked,
                }
            })
            .collect();
        mesh.links = (1..total)
            .map(|i| {
                let [hi, lo] = i.to_be_bytes();
                MeshLinkSpec {
                    a: i,
                    b: i + 1,
                    iface_a: format!("wg-n{}", i + 1),
                    iface_b: format!("wg-p{i}"),
                    addr_a: Ipv4Addr::new(10, hi, lo, 1),
                    addr_b: Ipv4Addr::new(10, hi, lo, 2),
                    mtu: 1420,
                    capacity_mbps: 1000.0,
                    transports: 1,
                }
            })
            .collect();
        mesh
    }

    #[test]
    fn mesh_over_256_active_nodes_fails_once_and_revoked_nodes_do_not_count() {
        let dir = std::env::temp_dir().join(format!(
            "veer-mesh-size-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        if is_inside_git_repo(&dir) {
            return;
        }
        std::fs::create_dir_all(&dir).unwrap();
        let admin_key = dir.join("admin.key");
        let (admin_pk, _) = generate_node_key(&admin_key).unwrap();

        let over = mk_chain_mesh(&admin_pk, 257, 0);
        let rep = validate_mesh(&over, None);
        let fails: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.severity == "fail")
            .collect();
        assert_eq!(fails.len(), 1, "{fails:?}");
        assert_eq!(fails[0].id, "mesh_size");
        assert!(render_mesh(&over, &admin_key, &dir.join("over")).is_err());

        let at_cap = mk_chain_mesh(&admin_pk, 261, 5);
        let rep = validate_mesh(&at_cap, None);
        assert_eq!(
            rep.fail,
            0,
            "{:?}",
            rep.findings.iter().find(|f| f.severity == "fail")
        );
        let out = dir.join("rendered");
        render_mesh(&at_cap, &admin_key, &out).unwrap();
        let cfg = std::fs::read_to_string(out.join("n1.veerd.toml")).unwrap();
        assert!(cfg.contains("\nmax_nodes = 256\n"), "{cfg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_writes_the_declared_usid_max_containers() {
        let pk = |seed: u8| encode_hex(&NodeIdentity::from_seed([seed; 32]).unwrap().ed25519_pk());
        let mut mesh = mk_sample_mesh(&pk(1), &pk(2), &pk(3));
        // What `veerd` reads back from each rendered fragment; `None` when the key is absent.
        let rendered = |mesh: &MeshSpec| -> Vec<Option<u8>> {
            mesh.nodes
                .iter()
                .map(|n| {
                    let toml = render_node_toml_fragment(mesh, n, &"0a".repeat(32));
                    let cfg = AgentConfig::from_toml_str(&toml).unwrap();
                    toml.contains("\nusid_max_containers = ")
                        .then_some(cfg.usid_max_containers)
                })
                .collect()
        };
        assert_eq!(rendered(&mesh), [None, None]);
        mesh.usid_max_containers = Some(1);
        assert_eq!(rendered(&mesh), [Some(1), Some(1)]);
        mesh.nodes[1].usid_max_containers = Some(2);
        assert_eq!(rendered(&mesh), [Some(1), Some(2)]);

        // A capability role declares the node single-container.
        mesh.usid_max_containers = Some(2);
        mesh.nodes[0].roles = vec!["v0.6".into()];
        mesh.nodes[1].usid_max_containers = None;
        assert_eq!(rendered(&mesh), [Some(1), Some(2)]);

        // `legacy-v2` is a wire-epoch role that can outlive the node's upgrade. Writing 1 for it
        // would hold the whole mesh at c=1, so only `plan` assumes the node is still old.
        mesh.nodes[0].roles = vec!["legacy-v2".into()];
        assert_eq!(rendered(&mesh), [Some(2), Some(2)]);
        mesh.usid_max_containers = None;
        assert_eq!(rendered(&mesh), [None, None]);
        let mut next = mesh.clone();
        next.generation += 1;
        let plan = plan_mesh_change(&mesh, &next).unwrap();
        assert_eq!(plan.predicted_mc_transition, "steady c=1 (max_hops=5)");
        next.nodes[0].usid_max_containers = Some(2);
        let plan = plan_mesh_change(&mesh, &next).unwrap();
        assert!(plan.predicted_mc_transition.starts_with("c=1 -> c=2"));

        for (mesh_wide, per_node) in [(Some(3), None), (None, Some(0))] {
            let mut bad = mk_sample_mesh(&pk(1), &pk(2), &pk(3));
            bad.usid_max_containers = mesh_wide;
            bad.nodes[1].usid_max_containers = per_node;
            let rep = validate_mesh(&bad, None);
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.id == "usid_max_containers" && f.severity == "fail"),
                "{mesh_wide:?}/{per_node:?}: {:?}",
                rep.findings
            );
        }
    }
}
