// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::compute::PolicyRuntime;
use crate::l2_runtime::L2_RESTART_HOLD_S;
use crate::netns_io::now_unix_ms;
use crate::sbfd::{sbfd_never_armed_window_ns, SBFD_MIN_ARM_REPLIES};
use crate::shipper::EventShipperHandle;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv6Addr;
use veer_common::{
    AbstractPath, AdjConfig, AgentConfig, DataplaneKind, NodeId, ObjectiveKind, ResolvedTransport,
    TeEvent, TransportMode,
};
use veer_dataplane::{
    check_observed_v4_route, create_backend, format_v6_block_32, BackendContext, DesiredRoute,
    DesiredV6Route, EncapSpecV6, NetnsRouteProgrammer, NexthopV6Spec, ObservedRoute, ObservedRule,
    ObservedV6Route, RouteActionV6, RouteKey, RouteKeyV6, AF_INET6_NL, AF_INET_NL,
};

pub(crate) fn elapsed_ms_between(start_ns: u64, end_ns: u64) -> f64 {
    end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0
}

pub(crate) fn elapsed_ms_since(start_ns: u64) -> f64 {
    elapsed_ms_between(start_ns, veer_probe::clock::mono_raw_ns().max(0) as u64)
}

/// Deterministic, non-colliding per-peer IPv6 nexthop ID scoped to `proto` (`16..=255`).
pub(crate) const fn peer_nexthop_id(proto: u8, peer_id: NodeId) -> u32 {
    ((proto as u32) << 16) | (peer_id.get() as u32)
}
/// Resolves the optional IPv6 gateway for a per-peer nexthop: attaches `remote_addr6` only when
/// `local_addr6` is also configured (indicating an on-link `/64` subnet such as Ethernet veth or
/// dual-addressed WireGuard); otherwise uses a device-only IPv6 nexthop (`gateway = None`).
pub(crate) fn transport_nexthop_gateway(tx: &ResolvedTransport) -> Option<Ipv6Addr> {
    if tx.local_addr6.is_some() {
        tx.remote_addr6.filter(|ip| !ip.is_unicast_link_local())
    } else {
        None
    }
}

/// Builds the main-table (`table 254`, `proto = cfg.route_proto`, `metric 512`) `/48` locator
/// override routes referencing per-peer nexthop `nh_id`, layered above untouched `proto 4`
/// (`metric 1024`) primary fallbacks.
pub(crate) fn build_main_transport_override_routes(
    cfg: &AgentConfig,
    peer_id: NodeId,
    nh_id: u32,
) -> Result<Vec<DesiredV6Route>, String> {
    let mut routes = Vec::with_capacity(2);
    for pfx in [&cfg.usid_prefix, &cfg.full_prefix] {
        let pfx_norm = pfx.trim_end_matches(':');
        let dst: Ipv6Addr = format!("{pfx_norm}:{:x}::", peer_id.get())
            .parse()
            .map_err(|e| format!("invalid peer locator {pfx_norm}:{:x}::: {e}", peer_id.get()))?;
        routes.push(DesiredV6Route {
            table_id: 254,
            dst,
            prefix_len: 48,
            proto: cfg.route_proto,
            action: RouteActionV6::Unicast,
            oif_name: None,
            gateway: None,
            mtu: None,
            metric: Some(512),
            nexthop_id: Some(nh_id),
            encap: EncapSpecV6::None,
        });
    }
    Ok(routes)
}

/// Atomically programs and 2PC-verifies per-peer IPv6 nexthops (`NLM_F_CREATE | NLM_F_REPLACE`,
/// never delete+add) and main-table `metric 512` `/48` locator overrides for `adj -> target_tx`.
/// Preserves untouched `proto 4 metric 1024` baseline locators at all times.
pub(crate) fn apply_peer_transport_2pc(
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
    adj: &AdjConfig,
    target_tx: &ResolvedTransport,
) -> Result<(), String> {
    let gw = transport_nexthop_gateway(target_tx);
    let main_nh = NexthopV6Spec {
        id: peer_nexthop_id(cfg.route_proto, adj.peer_id),
        proto: cfg.route_proto,
        oif_name: target_tx.iface.clone(),
        gateway: gw,
    };
    programmer.install_nexthop_v6(&main_nh)?;
    programmer.verify_nexthop_v6(&main_nh)?;

    let overrides = build_main_transport_override_routes(cfg, adj.peer_id, main_nh.id)?;
    for r in &overrides {
        programmer.install_v6_route(r)?;
    }
    for (r, res) in overrides
        .iter()
        .zip(programmer.verify_v6_routes_batch(&overrides))
    {
        res.map_err(|e| format!("verify {:?}/{}: {e}", r.dst, r.prefix_len))?;
    }

    for fa in &cfg.flex_algos {
        let fa_nh = NexthopV6Spec {
            id: peer_nexthop_id(fa.route_proto, adj.peer_id),
            proto: fa.route_proto,
            oif_name: target_tx.iface.clone(),
            gateway: gw,
        };
        programmer.install_nexthop_v6(&fa_nh)?;
        programmer.verify_nexthop_v6(&fa_nh)?;
    }
    Ok(())
}

/// Populates desired main-table `/48` locator overrides and per-peer nexthop IDs for all
/// active multi-transport adjacencies so startup orphan reconciliation preserves them while
/// still pruning stale peers' routes and nexthops.
pub(crate) fn populate_multi_transport_desired_spec(
    cfg: &AgentConfig,
    desired: &mut StartupDesiredSpec,
) {
    for adj in &cfg.probe.adjacencies {
        if !adj.has_extra_transports() || adj.transport_mode == TransportMode::PrimaryOnly {
            continue;
        }
        let main_nh = peer_nexthop_id(cfg.route_proto, adj.peer_id);
        desired.nexthops.insert((cfg.route_proto, main_nh));
        if let Ok(routes) = build_main_transport_override_routes(cfg, adj.peer_id, main_nh) {
            for r in routes {
                desired.v6_main_routes.insert(RouteKeyV6 {
                    table_id: r.table_id,
                    dst: r.dst,
                    prefix_len: r.prefix_len,
                });
            }
        }
        for fa in &cfg.flex_algos {
            desired
                .nexthops
                .insert((fa.route_proto, peer_nexthop_id(fa.route_proto, adj.peer_id)));
        }
    }
}

pub(crate) fn ensure_neighbor_locators(
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
) -> u64 {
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
                    eprintln!(
                        "WARN locator parse failed ({pfx}:{:x}::): {e}",
                        adj.peer_id.get()
                    );
                }
            }
        }
    }
    errs
}

pub(crate) fn compile_policy_route(
    backend: &dyn veer_dataplane::DataplaneBackend,
    base_ctx: &BackendContext,
    rule: &veer_common::PolicyRule,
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
        if let veer_dataplane::EncapSpec::Seg6 { segs, .. } = &mut route.encap {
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

/// Where S-BFD probe table routes are written; tests substitute a recorder.
pub(crate) trait ProbeRouteWriter {
    fn install_route(&mut self, route: &DesiredRoute) -> Result<(), String>;
}

impl ProbeRouteWriter for NetnsRouteProgrammer {
    fn install_route(&mut self, route: &DesiredRoute) -> Result<(), String> {
        NetnsRouteProgrammer::install_route(self, route)
    }
}

/// Installs fixed primary/backup S-BFD probe table routes and returns `(pri_ok, bk_ok)` (`Gate W1 P1-2`).
/// `false` means the table may not hold the slot's path: it stays dirty and its generation unpublished.
pub(crate) fn sync_probe_tables(
    programmer: &mut impl ProbeRouteWriter,
    backend: &dyn veer_dataplane::DataplaneBackend,
    ctx: &BackendContext,
    p: &PolicyRuntime,
    nf_frozen: bool,
) -> (bool, bool) {
    if p.rule.objective != ObjectiveKind::DisjointPair || p.rule.fast_probe_dst.is_none() {
        return (true, true);
    }
    // Frozen: nothing is written, so the tables still hold the previous paths.
    if nf_frozen {
        return (false, false);
    }
    let mut pri_ok = true;
    let mut bk_ok = true;
    if let (Some(pt), Some(bt)) = (p.rule.primary_probe_table, p.rule.backup_probe_table) {
        if pt <= 255 || bt <= 255 {
            return (true, true);
        }
        if let Some(ref pri) = p.primary_slot_path {
            match compile_policy_route(
                backend,
                ctx,
                &p.rule,
                pt,
                p.route_key.dst,
                p.route_key.prefix_len,
                pri,
            ) {
                Ok(pd) => {
                    if let Err(e) = programmer.install_route(&pd) {
                        eprintln!(
                            "WARN probe table {pt} install failed for '{}': {e}",
                            p.rule.name
                        );
                        pri_ok = false;
                    }
                }
                Err(_) => {
                    pri_ok = false;
                }
            }
        }
        if let Some(ref bk) = p.backup {
            match compile_policy_route(
                backend,
                ctx,
                &p.rule,
                bt,
                p.route_key.dst,
                p.route_key.prefix_len,
                bk,
            ) {
                Ok(bd) => {
                    if let Err(e) = programmer.install_route(&bd) {
                        eprintln!(
                            "WARN probe table {bt} install failed for '{}': {e}",
                            p.rule.name
                        );
                        bk_ok = false;
                    }
                }
                Err(_) => {
                    bk_ok = false;
                }
            }
        }
    }
    (pri_ok, bk_ok)
}

/// Where all restart holds end: before the L2 restart hold, whose followers wait for a committed
/// parent.
pub(crate) const fn sbfd_restart_hold_end_ns(startup_mono_s: u64) -> u64 {
    startup_mono_s
        .saturating_add(L2_RESTART_HOLD_S - 1)
        .saturating_mul(1_000_000_000)
}

/// Whether the first install of `cand` after a restart must wait for S-BFD.
///
/// Held while the route the kernel kept is slot 1's path and not `cand`, and slot 0 has not armed
/// on `cand`: moving off that route has no proof behind it, and the never-armed verdict needs time
/// to judge slot 0. A hold only vetoes: it installs and records nothing. It ends as soon as slot 1
/// stays silent (the kept route is dead too, so there is nothing to wait for), two never-armed
/// windows and 2 s after the slots were first bound, and at `end_ns` at the latest.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sbfd_restart_hold(
    p: &PolicyRuntime,
    cand: Option<&AbstractPath>,
    boot: &BTreeMap<RouteKey, ObservedRoute>,
    backend_ctx: &BackendContext,
    default_backend: DataplaneKind,
    ifindex: impl Fn(&str) -> Option<u32>,
    now_ns: u64,
    pri_timeout_ns: u64,
    bk_timeout_ns: u64,
    end_ns: u64,
) -> bool {
    let (None, Some(sbfd), Some(cand), Some(bk)) = (&p.sm.active, &p.sbfd, cand, &p.backup) else {
        return false;
    };
    {
        let st = sbfd.lock().unwrap_or_else(|e| e.into_inner());
        let wait = sbfd_never_armed_window_ns(pri_timeout_ns)
            .saturating_mul(2)
            .saturating_add(2_000_000_000);
        let timed_out = st
            .first_bound_ns
            .is_some_and(|t| now_ns >= t.saturating_add(wait));
        let armed = st.pri.rx_count >= SBFD_MIN_ARM_REPLIES && st.pri_hops == cand.hops;
        let dead_route = st.first_bound_ns.is_some() && st.bk_silent(now_ns, bk_timeout_ns);
        if now_ns >= end_ns || timed_out || armed || dead_route {
            return false;
        }
    }
    let backend = create_backend(p.rule.backend.unwrap_or(default_backend));
    // The MTU is not compared: path MTUs are still being re-learned.
    let kernel_follows = |path: &AbstractPath| {
        let Some(mtu) = boot.get(&p.route_key).and_then(|r| r.mtu) else {
            return false;
        };
        let compiled = compile_policy_route(
            backend.as_ref(),
            backend_ctx,
            &p.rule,
            p.route_key.table_id,
            p.route_key.dst,
            p.route_key.prefix_len,
            path,
        );
        compiled.is_ok_and(|mut route| {
            route.route_mtu = mtu;
            ifindex(&route.oif_name)
                .is_some_and(|oif| check_observed_v4_route(&route, oif, boot).is_ok())
        })
    };
    kernel_follows(bk) && !kernel_follows(cand)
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
        backend.as_ref(),
        backend_ctx,
        &p.rule,
        p.rule.table_id,
        p.route_key.dst,
        p.route_key.prefix_len,
        bk,
    ) else {
        *apply_errors += 1;
        p.in_sync = false;
        return false;
    };
    let install_start_ns = veer_probe::clock::mono_raw_ns().max(0) as u64;
    if let Err(e) = programmer.install_route(&desired) {
        *apply_errors += 1;
        p.in_sync = false;
        eprintln!("ERROR failover install '{}': {e}", p.rule.name);
        return false;
    }
    let verify_res = programmer.verify_routes_batch(std::slice::from_ref(&desired));
    let install_ms = Some(elapsed_ms_since(install_start_ns));
    if let Some(Err(ve)) = verify_res.into_iter().next() {
        // Strict 2PC (Mythos M2 + A5 batch verify everywhere): NEVER commit_install on verify failure!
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
    p.note_route_verified();
    p.last_summary = new_summary.clone();
    p.last_route_mtu = desired.route_mtu;
    p.last_inner_mtu = desired.inner_mtu;
    p.last_desired = Some(desired);
    if reason != "initial" {
        p.runtime_switches += 1;
    }
    eprintln!(
        "POLICY '{}' ({}) [{reason}]: {}",
        p.rule.name,
        kind.as_str(),
        p.last_summary
    );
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
        proof_age_ms: None,
        evidence_wait_ms: None,
        install_ms,
        detection_ms: None,
        primary_replies_during_evidence_wait: None,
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
            programmer,
            backend_ctx,
            cfg,
            &mut policies[pidx],
            &cur,
            &bk,
            reason,
            mono_s,
            events,
            shipper,
            verify_errors,
            apply_errors,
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
            backend.as_ref(),
            backend_ctx,
            &p.rule,
            p.rule.table_id,
            p.route_key.dst,
            p.route_key.prefix_len,
            &bk,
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
    let install_start_ns = veer_probe::clock::mono_raw_ns().max(0) as u64;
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
    let install_ms = Some(elapsed_ms_since(install_start_ns));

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
            p.note_route_verified();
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
                proof_age_ms: None,
                evidence_wait_ms: None,
                install_ms,
                detection_ms: None,
                primary_replies_during_evidence_wait: None,
            };
            deferred_logs.push((
                p.rule.name.clone(),
                kind.as_str().to_string(),
                new_summary.clone(),
                ev,
            ));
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

/// Snapshot of kernel objects owned by `veerd`'s configured protocols at startup,
/// used to preserve live routes before convergence and delete stale orphans once converged.
#[derive(Debug, Default)]
pub(crate) struct BootDataplaneSnapshot {
    pub(crate) v4_routes: BTreeMap<RouteKey, ObservedRoute>,
    pub(crate) v6_main_routes: BTreeMap<RouteKeyV6, ObservedV6Route>,
    pub(crate) v6_flex_routes: Vec<(u8, u32, BTreeMap<RouteKeyV6, ObservedV6Route>)>,
    pub(crate) v4_rules: Vec<ObservedRule>,
    pub(crate) v6_main_rules: Vec<ObservedRule>,
    pub(crate) v6_flex_rules: Vec<(u8, Vec<ObservedRule>)>,
    pub(crate) nexthops: Vec<(u8, Vec<u32>)>,
    /// Detailed main-protocol nexthops used to preserve a live multi-transport choice across restart.
    pub(crate) main_nexthop_details: BTreeMap<u32, (u32, Option<Ipv6Addr>)>,
}

/// Expected protocol-owned objects configured for the current daemon incarnation.
#[derive(Debug, Default)]
pub(crate) struct StartupDesiredSpec {
    pub(crate) route_proto: u8,
    pub(crate) manage_fwmark_rules: bool,
    pub(crate) v4_routes: BTreeSet<RouteKey>,
    pub(crate) v6_main_routes: BTreeSet<RouteKeyV6>,
    /// `(priority, fwmark, table_id)` tuples installed when `manage_fwmark_rules = true`.
    pub(crate) v4_rules: BTreeSet<(u32, u32, u32)>,
    /// `(priority, table_id, dst_v6, dst_len)` tuples for main `route_proto` IPv6 rules.
    pub(crate) v6_main_rules: BTreeSet<(u32, u32, Ipv6Addr, u8)>,
    /// Per Flex-Algo `proto -> (priority, table_id, dst_v6, dst_len)`.
    pub(crate) v6_flex_rules: BTreeMap<u8, (u32, u32, Ipv6Addr, u8)>,
    /// Desired protocol-owned nexthops `(proto, nh_id)` preserved across startup reconciliation.
    pub(crate) nexthops: BTreeSet<(u8, u32)>,
    /// Registered local SID routes `(proto, RouteKeyV6)` preserved across startup reconciliation
    /// so future L2 `End.DX2` and custom local SIDs are never reaped as orphans (`F2`).
    pub(crate) v6_local_sids: BTreeSet<(u8, RouteKeyV6)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct OrphanPlan {
    pub(crate) v4_routes: Vec<(RouteKey, u8)>,
    pub(crate) v6_routes: Vec<(u8, RouteKeyV6, u8, Option<u32>)>,
    pub(crate) rules: Vec<ObservedRule>,
    pub(crate) nexthops: Vec<(u8, u32)>,
}

impl BootDataplaneSnapshot {
    pub(crate) fn capture(
        programmer: &mut NetnsRouteProgrammer,
        cfg: &AgentConfig,
    ) -> Result<Self, String> {
        let v4_routes = programmer.dump_managed_v4_routes()?;
        let v6_main_routes = programmer
            .dump_v6_routes(cfg.route_proto, None)
            .unwrap_or_default();
        let v4_rules = programmer
            .dump_rules(AF_INET_NL, Some(cfg.route_proto))
            .unwrap_or_default();
        let v6_main_rules = programmer
            .dump_rules(AF_INET6_NL, Some(cfg.route_proto))
            .unwrap_or_default();
        let mut v6_flex_routes = Vec::with_capacity(cfg.flex_algos.len());
        let mut v6_flex_rules = Vec::with_capacity(cfg.flex_algos.len());
        let mut nexthops = Vec::new();
        let main_nexthop_details = programmer
            .dump_nexthops_detailed_for_proto(cfg.route_proto)
            .unwrap_or_default();
        let main_nhs: Vec<u32> = main_nexthop_details.keys().copied().collect();
        if !main_nhs.is_empty() {
            nexthops.push((cfg.route_proto, main_nhs));
        }
        for fa in &cfg.flex_algos {
            let routes = programmer
                .dump_v6_routes(fa.route_proto, None)
                .unwrap_or_default();
            v6_flex_routes.push((fa.route_proto, fa.table_id, routes));
            let rules = programmer
                .dump_rules(AF_INET6_NL, Some(fa.route_proto))
                .unwrap_or_default();
            v6_flex_rules.push((fa.route_proto, rules));
            let nhs = programmer
                .dump_nexthops_for_proto(fa.route_proto)
                .unwrap_or_default();
            if !nhs.is_empty() {
                nexthops.push((fa.route_proto, nhs));
            }
        }
        Ok(Self {
            v4_routes,
            v6_main_routes,
            v6_flex_routes,
            v4_rules,
            v6_main_rules,
            v6_flex_rules,
            nexthops,
            main_nexthop_details,
        })
    }
}

pub(crate) fn build_flex_desired_rules(
    cfg: &AgentConfig,
) -> BTreeMap<u8, (u32, u32, Ipv6Addr, u8)> {
    let mut map = BTreeMap::new();
    for fa in &cfg.flex_algos {
        if let Ok((blk, plen)) = format_v6_block_32(&fa.ula_prefix) {
            let pref = 110u32.saturating_add((fa.algo.saturating_sub(128)) as u32);
            map.insert(fa.route_proto, (pref, fa.table_id, blk, plen));
        }
    }
    map
}

pub(crate) fn compute_orphan_plan(
    snap: &BootDataplaneSnapshot,
    desired: &StartupDesiredSpec,
) -> OrphanPlan {
    let mut plan = OrphanPlan::default();
    for (key, obs) in &snap.v4_routes {
        if !desired.v4_routes.contains(key) {
            plan.v4_routes.push((key.clone(), obs.scope));
        }
    }
    for (key, obs) in &snap.v6_main_routes {
        if !desired.v6_main_routes.contains(key)
            && !desired
                .v6_local_sids
                .contains(&(desired.route_proto, key.clone()))
        {
            plan.v6_routes
                .push((desired.route_proto, key.clone(), obs.scope, obs.metric));
        }
    }
    // Cross-table Flex-Algo orphans (in-table Flex-Algo routes are reconciled by apply_flex_plans).
    for (proto, expected_tid, routes) in &snap.v6_flex_routes {
        for (key, obs) in routes {
            if key.table_id != *expected_tid
                && !desired.v6_local_sids.contains(&(*proto, key.clone()))
            {
                plan.v6_routes
                    .push((*proto, key.clone(), obs.scope, obs.metric));
            }
        }
    }
    if desired.manage_fwmark_rules {
        for r in &snap.v4_rules {
            let matches = match (r.priority, r.fwmark) {
                (Some(p), Some(m)) => desired.v4_rules.contains(&(p, m, r.table_id)),
                _ => false,
            };
            if !matches {
                plan.rules.push(r.clone());
            }
        }
    }
    for r in &snap.v6_main_rules {
        let matches = match (r.priority, r.dst_v6) {
            (Some(p), Some(dst)) => desired
                .v6_main_rules
                .contains(&(p, r.table_id, dst, r.dst_len)),
            _ => false,
        };
        if !matches {
            plan.rules.push(r.clone());
        }
    }
    for (proto, rules) in &snap.v6_flex_rules {
        let expected = desired.v6_flex_rules.get(proto);
        for r in rules {
            let matches = match (expected, r.priority, r.dst_v6) {
                (Some(&(ep, et, edst, elen)), Some(p), Some(dst)) => {
                    p == ep && r.table_id == et && dst == edst && r.dst_len == elen
                }
                _ => false,
            };
            if !matches {
                plan.rules.push(r.clone());
            }
        }
    }
    for (proto, ids) in &snap.nexthops {
        for &id in ids {
            if !desired.nexthops.contains(&(*proto, id)) {
                plan.nexthops.push((*proto, id));
            }
        }
    }
    plan
}

pub(crate) fn reconcile_startup_orphans(
    programmer: &mut NetnsRouteProgrammer,
    snap: &BootDataplaneSnapshot,
    desired: &StartupDesiredSpec,
) {
    let plan = compute_orphan_plan(snap, desired);
    for (key, scope) in &plan.v4_routes {
        eprintln!(
            "RECONCILE: deleting orphan proto {} v4 route {:?}",
            desired.route_proto, key
        );
        if let Err(e) = programmer.delete_route_with_scope(key, *scope) {
            eprintln!("WARN reconcile v4 route {:?} failed: {e}", key);
        }
    }
    for (proto, key, scope, metric) in &plan.v6_routes {
        eprintln!(
            "RECONCILE: deleting orphan proto {proto} v6 route {:?}",
            key
        );
        if let Err(e) = programmer.delete_v6_route_with_metric(key, *proto, *scope, *metric) {
            eprintln!("WARN reconcile v6 route {:?} failed: {e}", key);
        }
    }
    for rule in &plan.rules {
        eprintln!(
            "RECONCILE: deleting orphan proto {} rule family={} pref={:?} table={}",
            rule.proto, rule.family, rule.priority, rule.table_id
        );
        if let Err(e) = programmer.delete_rule(rule) {
            eprintln!("WARN reconcile rule {:?} failed: {e}", rule);
        }
    }
    for (proto, nh_id) in &plan.nexthops {
        eprintln!("RECONCILE: deleting orphan proto {proto} nexthop id={nh_id}");
        if let Err(e) = programmer.delete_nexthop(*nh_id, *proto) {
            eprintln!("WARN reconcile nexthop id={nh_id} failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn compute_orphan_plan_covers_v4_v6_rules_and_nexthops() {
        let usid: Ipv6Addr = "fd7e:7e00::".parse().unwrap();
        let full: Ipv6Addr = "fd7e:7e0f::".parse().unwrap();
        let flex: Ipv6Addr = "fd7e:7e80::".parse().unwrap();
        let orphan_v6: Ipv6Addr = "fd7e:7eff::".parse().unwrap();

        let keep_v4 = RouteKey {
            table_id: 1010,
            dst: Ipv4Addr::new(10, 99, 4, 0),
            prefix_len: 24,
        };
        let orphan_v4 = RouteKey {
            table_id: 1099,
            dst: Ipv4Addr::new(10, 99, 9, 0),
            prefix_len: 24,
        };
        let mk_v4 = |k: &RouteKey| ObservedRoute {
            key: k.clone(),
            proto: 199,
            rtm_type: 1,
            scope: 0,
            oif_index: 2,
            gateway: None,
            mtu: None,
            encap_type: None,
            seg6_mode: None,
            seg6_segs: Vec::new(),
            mpls_labels: Vec::new(),
        };
        let mk_v6 = |k: &RouteKeyV6, proto: u8| ObservedV6Route {
            key: k.clone(),
            proto,
            rtm_type: 1,
            scope: 0,
            oif_index: 2,
            gateway: None,
            mtu: None,
            metric: None,
            nexthop_id: None,
            encap_type: None,
            seg6_mode: None,
            seg6_segs: Vec::new(),
            seg6_local: None,
        };

        let mut snap = BootDataplaneSnapshot::default();
        snap.v4_routes.insert(keep_v4.clone(), mk_v4(&keep_v4));
        snap.v4_routes.insert(orphan_v4.clone(), mk_v4(&orphan_v4));

        let keep_v6_k = RouteKeyV6 {
            table_id: 254,
            dst: usid,
            prefix_len: 32,
        };
        let orphan_v6_k = RouteKeyV6 {
            table_id: 254,
            dst: orphan_v6,
            prefix_len: 32,
        };
        snap.v6_main_routes
            .insert(keep_v6_k.clone(), mk_v6(&keep_v6_k, 199));
        snap.v6_main_routes
            .insert(orphan_v6_k.clone(), mk_v6(&orphan_v6_k, 199));

        let flex_in_tbl = RouteKeyV6 {
            table_id: 1601,
            dst: flex,
            prefix_len: 32,
        };
        let flex_wrong_tbl = RouteKeyV6 {
            table_id: 1699,
            dst: flex,
            prefix_len: 32,
        };
        let mut fm = BTreeMap::new();
        fm.insert(flex_in_tbl.clone(), mk_v6(&flex_in_tbl, 201));
        fm.insert(flex_wrong_tbl.clone(), mk_v6(&flex_wrong_tbl, 201));
        snap.v6_flex_routes.push((201, 1601, fm));

        snap.v4_rules.push(ObservedRule {
            family: AF_INET_NL,
            dst_len: 0,
            proto: 199,
            priority: Some(800),
            fwmark: Some(10),
            table_id: 1010,
            dst_v4: None,
            dst_v6: None,
        });
        snap.v4_rules.push(ObservedRule {
            family: AF_INET_NL,
            dst_len: 0,
            proto: 199,
            priority: Some(801),
            fwmark: Some(99),
            table_id: 1099,
            dst_v4: None,
            dst_v6: None,
        });
        snap.v6_main_rules.push(ObservedRule {
            family: AF_INET6_NL,
            dst_len: 32,
            proto: 199,
            priority: Some(100),
            fwmark: None,
            table_id: 254,
            dst_v4: None,
            dst_v6: Some(usid),
        });
        snap.v6_main_rules.push(ObservedRule {
            family: AF_INET6_NL,
            dst_len: 32,
            proto: 199,
            priority: Some(109),
            fwmark: None,
            table_id: 254,
            dst_v4: None,
            dst_v6: Some(orphan_v6),
        });
        snap.v6_flex_rules.push((
            201,
            vec![
                ObservedRule {
                    family: AF_INET6_NL,
                    dst_len: 32,
                    proto: 201,
                    priority: Some(110),
                    fwmark: None,
                    table_id: 1601,
                    dst_v4: None,
                    dst_v6: Some(flex),
                },
                ObservedRule {
                    family: AF_INET6_NL,
                    dst_len: 32,
                    proto: 201,
                    priority: Some(110),
                    fwmark: None,
                    table_id: 1699,
                    dst_v4: None,
                    dst_v6: Some(flex),
                },
            ],
        ));
        snap.nexthops.push((201, vec![7001]));

        let mut desired = StartupDesiredSpec {
            route_proto: 199,
            manage_fwmark_rules: true,
            ..Default::default()
        };
        desired.v4_routes.insert(keep_v4);
        desired.v6_main_routes.insert(keep_v6_k);
        desired.v6_main_routes.insert(RouteKeyV6 {
            table_id: 254,
            dst: full,
            prefix_len: 32,
        });
        desired.v4_rules.insert((800, 10, 1010));
        desired.v6_main_rules.insert((100, 254, usid, 32));
        desired.v6_main_rules.insert((101, 254, full, 32));
        desired.v6_flex_rules.insert(201, (110, 1601, flex, 32));

        let plan = compute_orphan_plan(&snap, &desired);
        assert_eq!(plan.v4_routes, vec![(orphan_v4, 0)]);
        assert_eq!(
            plan.v6_routes,
            vec![(199, orphan_v6_k, 0, None), (201, flex_wrong_tbl, 0, None)]
        );
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(plan.nexthops, vec![(201, 7001)]);

        // When manage_fwmark_rules = false, operator-managed v4 rules are left untouched.
        desired.manage_fwmark_rules = false;
        let plan_no_fw = compute_orphan_plan(&snap, &desired);
        assert_eq!(plan_no_fw.rules.len(), 2);

        // Multi-transport desired nexthops are preserved while stale nexthops are pruned.
        let keep_nh = peer_nexthop_id(199, NodeId::new(2).unwrap());
        let stale_nh = peer_nexthop_id(199, NodeId::new(9).unwrap());
        snap.nexthops.push((199, vec![keep_nh, stale_nh]));
        desired.nexthops.insert((199, keep_nh));
        let plan_nh = compute_orphan_plan(&snap, &desired);
        assert!(plan_nh.nexthops.contains(&(199, stale_nh)));
        assert!(!plan_nh.nexthops.contains(&(199, keep_nh)));
    }

    #[test]
    fn orphan_reaper_skips_registered_v6_local_sids() {
        let dx2_keep: Ipv6Addr = "fd7e:7e00:1:f801::".parse().unwrap();
        let dx2_stale: Ipv6Addr = "fd7e:7e00:1:f802::".parse().unwrap();
        let k_keep = RouteKeyV6 {
            table_id: 254,
            dst: dx2_keep,
            prefix_len: 64,
        };
        let k_stale = RouteKeyV6 {
            table_id: 254,
            dst: dx2_stale,
            prefix_len: 64,
        };
        let mk = |k: &RouteKeyV6| ObservedV6Route {
            key: k.clone(),
            proto: 199,
            rtm_type: 1,
            scope: 0,
            oif_index: 5,
            gateway: None,
            mtu: None,
            metric: Some(128),
            nexthop_id: None,
            encap_type: Some(7),
            seg6_mode: None,
            seg6_segs: Vec::new(),
            seg6_local: Some(veer_dataplane::Seg6LocalSpec::EndDx2 { oif: 5 }),
        };
        let mut snap = BootDataplaneSnapshot::default();
        snap.v6_main_routes.insert(k_keep.clone(), mk(&k_keep));
        snap.v6_main_routes.insert(k_stale.clone(), mk(&k_stale));

        let mut desired = StartupDesiredSpec {
            route_proto: 199,
            ..Default::default()
        };
        desired.v6_local_sids.insert((199, k_keep.clone()));

        let plan = compute_orphan_plan(&snap, &desired);
        assert_eq!(plan.v6_routes.len(), 1);
        assert_eq!(plan.v6_routes[0].1, k_stale);
    }
}
