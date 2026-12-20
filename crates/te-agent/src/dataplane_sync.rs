// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::compute::PolicyRuntime;
use crate::netns_io::now_unix_ms;
use crate::shipper::EventShipperHandle;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use te_common::{AbstractPath, AgentConfig, ObjectiveKind, TeEvent};
use te_dataplane::{create_backend, BackendContext, DesiredRoute, NetnsRouteProgrammer};

pub(crate) fn ensure_neighbor_locators(programmer: &mut NetnsRouteProgrammer, cfg: &AgentConfig) -> u64 {
    if !cfg.manage_locator_routes {
        return 0;
    }
    let mut errs = 0u64;
    for adj in &cfg.probe.adjacencies {
        // Use hexadecimal formatting ({:x}) to match SRv6 locator encoding for NodeId >= 10 (Mythos M10).
        for pfx in [&cfg.usid_prefix, &cfg.full_prefix] {
            match format!("{pfx}:{:x}::", adj.peer_id.get()).parse::<Ipv6Addr>() {
                Ok(p) => {
                    if let Err(e) = programmer.ensure_v6_locator_route(p, 48, &adj.iface) {
                        errs += 1;
                        eprintln!("WARN locator repair failed ({p}/48 dev {}): {e}", adj.iface);
                    }
                }
                Err(e) => {
                    errs += 1;
                    eprintln!("WARN locator parse failed ({pfx}:{:x}::): {e}", adj.peer_id.get());
                }
            }
        }
    }
    errs
}

pub(crate) fn compile_policy_route(
    backend: &dyn te_dataplane::DataplaneBackend,
    base_ctx: &BackendContext,
    rule: &te_common::PolicyRule,
    table_id: u32,
    dst: std::net::Ipv4Addr,
    prefix_len: u8,
    path: &AbstractPath,
) -> Result<DesiredRoute, String> {
    let owned_ctx;
    let ctx = if let Some(sf) = rule.service_func {
        let mut c = base_ctx.clone();
        c.service_func = sf;
        owned_ctx = c;
        &owned_ctx
    } else {
        base_ctx
    };
    let mut route = backend.compile(ctx, table_id, dst, prefix_len, path)?;
    if !rule.service_chain_sids.is_empty() {
        if let te_dataplane::EncapSpec::Seg6 { segs, .. } = &mut route.encap {
            let mut prefix_sids = Vec::with_capacity(rule.service_chain_sids.len());
            for s in &rule.service_chain_sids {
                prefix_sids.push(s.parse::<Ipv6Addr>().map_err(|e| e.to_string())?);
            }
            prefix_sids.append(segs);
            *segs = prefix_sids;
            // Recompute MTU from final segment count after prepending service chain SIDs (Mythos M7).
            let new_cnt = segs.len();
            let real = backend.real_overhead(new_cnt);
            let headroom = backend.kernel_headroom(new_cnt);
            let base = path.min_verified_mtu.max(1280);
            let inner = base.saturating_sub(real);
            route.real_overhead = real;
            route.kernel_headroom = headroom;
            route.inner_mtu = inner;
            route.route_mtu = (inner as u32) + (headroom as u32);
        } else {
            return Err("service_chain_sids requires SRv6 seg6 encap backend".to_string());
        }
    }
    Ok(route)
}

pub(crate) fn sync_probe_tables(
    programmer: &mut NetnsRouteProgrammer,
    backend: &dyn te_dataplane::DataplaneBackend,
    ctx: &BackendContext,
    p: &PolicyRuntime,
    nf_frozen: bool,
) {
    if nf_frozen || p.rule.objective != ObjectiveKind::DisjointPair {
        return;
    }
    if let (Some(pt), Some(bt)) = (p.rule.primary_probe_table, p.rule.backup_probe_table) {
        if let Some(ref pri) = p.primary_slot_path {
            if let Ok(pd) = compile_policy_route(
                backend, ctx, &p.rule, pt, p.route_key.dst, p.route_key.prefix_len, pri,
            ) {
                if let Err(e) = programmer.install_route(&pd) {
                    eprintln!("WARN probe table {pt} install failed for '{}': {e}", p.rule.name);
                }
            }
        }
        if let Some(ref bk) = p.backup {
            if let Ok(bd) = compile_policy_route(
                backend, ctx, &p.rule, bt, p.route_key.dst, p.route_key.prefix_len, bk,
            ) {
                if let Err(e) = programmer.install_route(&bd) {
                    eprintln!("WARN probe table {bt} install failed for '{}': {e}", p.rule.name);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_failover_2pc(
    programmer: &mut NetnsRouteProgrammer,
    backend_ctx: &BackendContext,
    cfg: &AgentConfig,
    p: &mut PolicyRuntime,
    cur: &AbstractPath,
    bk: &AbstractPath,
    reason: &str,
    mono_s: u64,
    events: &mut VecDeque<TeEvent>,
    shipper: &EventShipperHandle,
    verify_errors: &mut u64,
    apply_errors: &mut u64,
) -> bool {
    let kind = p.rule.backend.unwrap_or(cfg.default_backend);
    let backend = create_backend(kind);
    let Ok(desired) = compile_policy_route(
        backend.as_ref(), backend_ctx, &p.rule, p.rule.table_id,
        p.route_key.dst, p.route_key.prefix_len, bk,
    ) else {
        *apply_errors += 1;
        p.in_sync = false;
        return false;
    };
    if let Err(e) = programmer.install_route(&desired) {
        *apply_errors += 1;
        p.in_sync = false;
        eprintln!("ERROR failover install '{}': {e}", p.rule.name);
        return false;
    }
    if let Err(ve) = programmer.verify_route(&desired) {
        // Strict 2PC (Mythos M2): NEVER commit_install when verify_route fails!
        *verify_errors += 1;
        p.in_sync = false;
        eprintln!("ERROR failover verify '{}': {ve}", p.rule.name);
        return false;
    }
    let old_hops = cur.hops.iter().map(|h| h.get()).collect();
    let new_hops = bk.hops.iter().map(|h| h.get()).collect();
    let old_summary = p.last_summary.clone();
    let new_summary = backend.human_summary(&desired);
    p.sm.commit_install(mono_s, bk.clone(), true);
    p.refresh_using_backup();
    p.in_sync = true;
    p.last_summary = new_summary.clone();
    p.last_route_mtu = desired.route_mtu;
    p.last_inner_mtu = desired.inner_mtu;
    p.last_desired = Some(desired);
    if reason != "initial" {
        p.runtime_switches += 1;
    }
    eprintln!("POLICY '{}' ({}) [{reason}]: {}", p.rule.name, kind.as_str(), p.last_summary);
    let ev = TeEvent {
        ts_unix_ms: now_unix_ms(),
        node: cfg.probe.node_name.clone(),
        policy: p.rule.name.clone(),
        color: p.rule.color.0,
        backend: kind.as_str().to_string(),
        reason: reason.to_string(),
        old_hops,
        new_hops,
        old_summary,
        new_summary,
        old_cost_ms: Some(cur.cost_ms),
        new_cost_ms: bk.cost_ms,
    };
    shipper.try_ship(ev.clone());
    events.push_back(ev);
    while events.len() > 64 {
        events.pop_front();
    }
    true
}

/// P1-3: Batched multi-policy 2PC failover — installs all affected routes in one netlink flush,
/// verifies via table-filtered batch dumps, commits only verified policies, and defers logging/events.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_failovers_batch_2pc(
    programmer: &mut NetnsRouteProgrammer,
    backend_ctx: &BackendContext,
    cfg: &AgentConfig,
    policies: &mut [PolicyRuntime],
    plans: Vec<(usize, AbstractPath, AbstractPath)>,
    reason: &str,
    mono_s: u64,
    events: &mut VecDeque<TeEvent>,
    shipper: &EventShipperHandle,
    verify_errors: &mut u64,
    apply_errors: &mut u64,
    events_gen: &mut u64,
) -> Vec<usize> {
    if plans.is_empty() {
        return Vec::new();
    }
    if plans.len() == 1 {
        let (pidx, cur, bk) = plans.into_iter().next().unwrap();
        if apply_failover_2pc(
            programmer, backend_ctx, cfg, &mut policies[pidx], &cur, &bk,
            reason, mono_s, events, shipper, verify_errors, apply_errors,
        ) {
            *events_gen = events_gen.wrapping_add(1);
            return vec![pidx];
        }
        return Vec::new();
    }

    let mut staged: Vec<(usize, AbstractPath, AbstractPath, DesiredRoute, String)> =
        Vec::with_capacity(plans.len());
    let mut routes: Vec<DesiredRoute> = Vec::with_capacity(plans.len());
    for (pidx, cur, bk) in plans {
        let p = &mut policies[pidx];
        let kind = p.rule.backend.unwrap_or(cfg.default_backend);
        let backend = create_backend(kind);
        match compile_policy_route(
            backend.as_ref(), backend_ctx, &p.rule, p.rule.table_id,
            p.route_key.dst, p.route_key.prefix_len, &bk,
        ) {
            Ok(d) => {
                let summary = backend.human_summary(&d);
                routes.push(d.clone());
                staged.push((pidx, cur, bk, d, summary));
            }
            Err(_) => {
                *apply_errors += 1;
                p.in_sync = false;
            }
        }
    }
    if routes.is_empty() {
        return Vec::new();
    }
    let install_res = programmer.install_routes_batch(&routes);
    let mut verify_indices = Vec::new();
    let mut verify_routes = Vec::new();
    for (i, r) in install_res.iter().enumerate() {
        if r.is_ok() {
            verify_indices.push(i);
            verify_routes.push(routes[i].clone());
        } else {
            *apply_errors += 1;
            policies[staged[i].0].in_sync = false;
        }
    }
    let verify_res = if !verify_routes.is_empty() {
        programmer.verify_routes_batch(&verify_routes)
    } else {
        Vec::new()
    };

    let mut committed = Vec::new();
    let mut deferred_logs: Vec<(String, String, String, TeEvent)> = Vec::new();
    for (vi, &si) in verify_indices.iter().enumerate() {
        let (ref pidx, ref cur, ref bk, ref desired, ref new_summary) = staged[si];
        if verify_res.get(vi).is_some_and(Result::is_ok) {
            let p = &mut policies[*pidx];
            let kind = p.rule.backend.unwrap_or(cfg.default_backend);
            let old_hops = cur.hops.iter().map(|h| h.get()).collect();
            let new_hops = bk.hops.iter().map(|h| h.get()).collect();
            let old_summary = p.last_summary.clone();
            p.sm.commit_install(mono_s, bk.clone(), true);
            p.refresh_using_backup();
            p.in_sync = true;
            p.last_summary = new_summary.clone();
            p.last_route_mtu = desired.route_mtu;
            p.last_inner_mtu = desired.inner_mtu;
            p.last_desired = Some(desired.clone());
            if reason != "initial" {
                p.runtime_switches += 1;
            }
            let ev = TeEvent {
                ts_unix_ms: now_unix_ms(),
                node: cfg.probe.node_name.clone(),
                policy: p.rule.name.clone(),
                color: p.rule.color.0,
                backend: kind.as_str().to_string(),
                reason: reason.to_string(),
                old_hops,
                new_hops,
                old_summary,
                new_summary: new_summary.clone(),
                old_cost_ms: Some(cur.cost_ms),
                new_cost_ms: bk.cost_ms,
            };
            deferred_logs.push((p.rule.name.clone(), kind.as_str().to_string(), new_summary.clone(), ev));
            committed.push(*pidx);
        } else {
            *verify_errors += 1;
            policies[*pidx].in_sync = false;
        }
    }
    // Deferred logging & event shipping (never slows the netlink route flush!).
    for (pname, bkind, summary, ev) in deferred_logs {
        eprintln!("POLICY '{pname}' ({bkind}) [{reason}]: {summary}");
        shipper.try_ship(ev.clone());
        events.push_back(ev);
        while events.len() > 64 {
            events.pop_front();
        }
        *events_gen = events_gen.wrapping_add(1);
    }
    committed
}
