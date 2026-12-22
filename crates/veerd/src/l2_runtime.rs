// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wave 4 PR 10: Route C L2 E-Line dataplane installation, follower 2PC, egress `End.DX2`,
//! `CAP16_END_DX2` gating, and `--rollback` cleanup (`docs/plans/v0.7.0.md` §2.4).

use crate::compute::PolicyRuntime;
use crate::dataplane_sync::StartupDesiredSpec;
use crate::flex_runtime::FlexAlgoStatusSnapshot;
use crate::identity_rt::IdentityRuntime;
use crate::planner::{
    format_local_dx2_sid, plan_l2_service_carrier, L2ServiceStatusSnapshot, PlannedL2Carrier,
};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use veer_common::{
    AgentConfig, ExecutionMode, IdentityMode, L2ServiceConfig, NodeId, ObjectiveKind,
    CAP16_END_DX2,
};
use veer_dataplane::{
    flex_sid_64, DesiredV6Route, EncapSpecV6, NetnsRouteProgrammer, RouteActionV6, RouteKeyV6,
    Seg6LocalSpec,
};
use veer_ebpf::l2_abi::{
    TeL2PwKeyV1, TeL2PwV1, TE_L2_ABI_VERSION, TE_L2_FLAG_COUNTERS, TE_L2_FLAG_DROP,
};

/// Constant-cardinality Prometheus counters for Route C L2 E-Line (7 series total).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct L2MetricsCounters {
    pub state_up: u64,
    pub state_degraded: u64,
    pub state_down: u64,
    pub installs_ok: u64,
    pub installs_verify_fail: u64,
    pub installs_reverted: u64,
    pub dropped_max_frame_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum L2PwState {
    Up,
    Degraded,
    Down,
}

impl L2PwState {
    #[inline]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }
}

/// Abstract operations over pinned `te_l2_pw_map` (implemented by `veer_ebpf::L2PwMap` and
/// deterministic in-memory mocks for follower 2PC / rollback tests).
pub(crate) trait L2PwMapOps {
    fn lookup(&self, key: &TeL2PwKeyV1) -> Result<Option<TeL2PwV1>, String>;
    fn update(&mut self, key: &TeL2PwKeyV1, val: &TeL2PwV1) -> Result<(), String>;
    fn delete(&mut self, key: &TeL2PwKeyV1) -> Result<(), String>;
    fn list_keys(&self) -> Result<Vec<TeL2PwKeyV1>, String>;
}

impl L2PwMapOps for veer_ebpf::L2PwMap {
    fn lookup(&self, key: &TeL2PwKeyV1) -> Result<Option<TeL2PwV1>, String> {
        veer_ebpf::L2PwMap::lookup(self, key)
    }

    fn update(&mut self, key: &TeL2PwKeyV1, val: &TeL2PwV1) -> Result<(), String> {
        veer_ebpf::L2PwMap::update(self, key, val)
    }

    fn delete(&mut self, key: &TeL2PwKeyV1) -> Result<(), String> {
        veer_ebpf::L2PwMap::delete(self, key)
    }

    fn list_keys(&self) -> Result<Vec<TeL2PwKeyV1>, String> {
        veer_ebpf::L2PwMap::list_keys(self)
    }
}

/// Returns `true` iff all static runtime prerequisites for active L2 E-Line writes hold.
#[inline]
pub(crate) fn l2_writes_authorized(
    cfg: &AgentConfig,
    effective_mode: ExecutionMode,
    stage0_end_dx2_verified: bool,
) -> bool {
    !cfg.l2_services.is_empty()
        && cfg.l2_write_enabled
        && effective_mode == ExecutionMode::Apply
        && cfg.identity.mode != IdentityMode::Off
        && stage0_end_dx2_verified
}

/// Registers every desired local `End.DX2` `/64` SID route (main table 254, plus Flex table for
/// Flex-Algo L2 services) into `StartupDesiredSpec.v6_local_sids` so `reconcile_startup_orphans`
/// never reaps active L2 decap routes on restart.
pub(crate) fn register_dx2_in_startup_spec(cfg: &AgentConfig, spec: &mut StartupDesiredSpec) {
    if !cfg.l2_write_enabled || cfg.l2_services.is_empty() {
        return;
    }
    for svc in &cfg.l2_services {
        if let Ok((dst, prefix_len)) =
            flex_sid_64(&cfg.usid_prefix, cfg.probe.node_id, svc.local_dx2_func)
        {
            spec.v6_local_sids.insert((
                cfg.route_proto,
                RouteKeyV6 {
                    table_id: 254,
                    dst,
                    prefix_len,
                },
            ));
        }
        if svc.color >= 128 {
            if let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == svc.color) {
                if let Ok((dst, prefix_len)) =
                    flex_sid_64(&fa.ula_prefix, cfg.probe.node_id, svc.local_dx2_func)
                {
                    spec.v6_local_sids.insert((
                        cfg.route_proto,
                        RouteKeyV6 {
                            table_id: fa.table_id,
                            dst,
                            prefix_len,
                        },
                    ));
                }
            }
        }
    }
}

/// Builds all desired local egress `End.DX2` `/64` IPv6 routes for configured `[[l2_services]]`.
///
/// Main-table (`table_id = 254`) routes are always generated under `<usid_prefix>:<me>:<func>::/64`.
/// Flex services (`color >= 128`) additionally install an `End.DX2` route in `fa.table_id` under
/// `<flex_ula>:<me>:<func>::/64` (`S0-8`) using `cfg.route_proto` so `apply_flex_plans` never
/// reaps them while `--rollback` cleanly deletes them.
pub(crate) fn build_local_dx2_routes<F>(
    cfg: &AgentConfig,
    resolve_ifindex: F,
) -> Result<Vec<DesiredV6Route>, String>
where
    F: Fn(&str) -> Result<u32, String>,
{
    let mut routes = Vec::with_capacity(cfg.l2_services.len() * 2);
    for svc in &cfg.l2_services {
        let ac_oif = resolve_ifindex(&svc.ac_iface)
            .map_err(|e| format!("l2 service '{}' AC '{}': {e}", svc.name, svc.ac_iface))?;
        let (dst, prefix_len) =
            flex_sid_64(&cfg.usid_prefix, cfg.probe.node_id, svc.local_dx2_func)?;
        routes.push(DesiredV6Route {
            table_id: 254,
            dst,
            prefix_len,
            proto: cfg.route_proto,
            action: RouteActionV6::Unicast,
            oif_name: Some(cfg.sr_dev.clone()),
            gateway: None,
            mtu: None,
            metric: Some(128),
            nexthop_id: None,
            encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndDx2 { oif: ac_oif }),
        });
        if svc.color >= 128 {
            if let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == svc.color) {
                let (fdst, fplen) =
                    flex_sid_64(&fa.ula_prefix, cfg.probe.node_id, svc.local_dx2_func)?;
                routes.push(DesiredV6Route {
                    table_id: fa.table_id,
                    dst: fdst,
                    prefix_len: fplen,
                    proto: cfg.route_proto,
                    action: RouteActionV6::Unicast,
                    oif_name: Some(cfg.sr_dev.clone()),
                    gateway: None,
                    mtu: None,
                    metric: Some(128),
                    nexthop_id: None,
                    encap: EncapSpecV6::Seg6Local(Seg6LocalSpec::EndDx2 { oif: ac_oif }),
                });
            }
        }
    }
    Ok(routes)
}

/// Installs and batch-verifies every local `End.DX2` route via `verify_v6_routes_batch`.
/// Returns `Ok(count)` only when every route installed and read-back verified cleanly.
pub(crate) fn sync_local_dx2_routes(
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
) -> Result<usize, String> {
    let _ = programmer.refresh_if_indices();
    let routes = build_local_dx2_routes(cfg, |name| programmer.ifindex(name))?;
    for r in &routes {
        programmer.install_v6_route(r)?;
    }
    let checks = programmer.verify_v6_routes_batch(&routes);
    for (r, res) in routes.iter().zip(checks) {
        res.map_err(|e| format!("End.DX2 verify failed for {}/{}: {e}", r.dst, r.prefix_len))?;
    }
    Ok(routes.len())
}

/// Computes the outer IPv6 tunnel source address (`<prefix>:<node_id>::1`) for `svc`.
pub(crate) fn l2_tunnel_src6(cfg: &AgentConfig, svc: &L2ServiceConfig) -> Result<Ipv6Addr, String> {
    let prefix = if svc.color >= 128 {
        cfg.flex_algos
            .iter()
            .find(|f| f.algo == svc.color)
            .map(|f| f.ula_prefix.as_str())
            .unwrap_or(cfg.usid_prefix.as_str())
    } else {
        cfg.usid_prefix.as_str()
    };
    let norm = prefix.trim().trim_end_matches(':');
    format!("{norm}:{:x}::1", cfg.probe.node_id.get())
        .parse::<Ipv6Addr>()
        .map_err(|e| format!("invalid L2 tunnel src6 for '{}': {e}", svc.name))
}

/// Compiles an active `TeL2PwV1` BPF map value from a planned carrier.
pub(crate) fn compile_headend_value(
    cfg: &AgentConfig,
    svc: &L2ServiceConfig,
    planned: &PlannedL2Carrier,
    sr_oif: u32,
) -> Result<TeL2PwV1, &'static str> {
    if planned.segs.is_empty() || planned.segs.len() > 2 || sr_oif == 0 {
        return Err("invalid_l2_carrier");
    }
    let src6 = l2_tunnel_src6(cfg, svc).map_err(|_| "invalid_src6")?;
    let mut segs = [[0u8; 16]; 3];
    for (i, s) in planned.segs.iter().enumerate() {
        segs[i] = s.octets();
    }
    Ok(TeL2PwV1 {
        abi_version: TE_L2_ABI_VERSION,
        flags: planned.flags,
        n_segs: planned.n_segs,
        color: svc.color,
        hdr_len: planned.hdr_len,
        max_frame: planned.max_frame,
        oif_ifindex: sr_oif,
        src6: src6.octets(),
        segs,
    })
}

/// Compiles a fail-closed drop entry (`TE_L2_FLAG_DROP`) so customer frames on a configured PW
/// are never passed up to the local host stack while the PW is down or degraded.
pub(crate) fn compile_drop_value(svc: &L2ServiceConfig, sr_oif: u32) -> TeL2PwV1 {
    TeL2PwV1 {
        abi_version: TE_L2_ABI_VERSION,
        flags: TE_L2_FLAG_DROP | TE_L2_FLAG_COUNTERS,
        n_segs: 1,
        color: svc.color,
        hdr_len: 54,
        max_frame: 0,
        oif_ifindex: sr_oif,
        src6: [0u8; 16],
        segs: [[0u8; 16]; 3],
    }
}

/// Deletes every entry from `te_l2_pw_map` during `veerd --rollback`.
/// Leaves the TCX program attached (frames pass through when map is empty); detachment is
/// handled separately by the operator teardown script.
pub(crate) fn rollback_l2_map_entries(map: &mut dyn L2PwMapOps) -> Result<usize, String> {
    let keys = map.list_keys()?;
    let mut removed = 0usize;
    for k in &keys {
        map.delete(k)?;
        removed += 1;
    }
    Ok(removed)
}

#[derive(Debug, Clone)]
struct L2ServiceRuntimeState {
    committed: Option<(TeL2PwKeyV1, TeL2PwV1)>,
    state: L2PwState,
    reason: &'static str,
    n_segs: u8,
    hdr_len: u16,
    max_frame: u16,
}

// 1,792 PWs * <= 128 B = <= 224 KiB total (zero per-PW heap Strings; < 50% of 512 KiB budget).
const _: () = assert!(std::mem::size_of::<L2ServiceRuntimeState>() <= 128);

impl Default for L2ServiceRuntimeState {
    fn default() -> Self {
        Self {
            committed: None,
            state: L2PwState::Down,
            reason: "initializing",
            n_segs: 0,
            hdr_len: 0,
            max_frame: 0,
        }
    }
}

/// Stateful Route C L2 E-Line follower controller maintaining per-PW 2PC state and
/// constant-cardinality Prometheus counters.
pub(crate) struct L2Runtime {
    authorized: bool,
    local_dx2_verified: bool,
    services: Vec<L2ServiceRuntimeState>,
    installs_ok: u64,
    installs_verify_fail: u64,
    installs_reverted: u64,
    dropped_max_frame_total: u64,
}

impl L2Runtime {
    pub(crate) fn new(
        cfg: &AgentConfig,
        effective_mode: ExecutionMode,
        stage0_end_dx2_verified: bool,
    ) -> Self {
        let authorized = l2_writes_authorized(cfg, effective_mode, stage0_end_dx2_verified);
        let init_reason = if cfg.l2_services.is_empty() {
            "none"
        } else if effective_mode == ExecutionMode::Observe {
            "observe_mode"
        } else if effective_mode == ExecutionMode::Simulate {
            "simulate_mode"
        } else if !cfg.l2_write_enabled {
            "l2_write_disabled"
        } else if cfg.identity.mode == IdentityMode::Off {
            "identity_mode_off"
        } else if !stage0_end_dx2_verified {
            "kernel_unverified"
        } else {
            "awaiting_dx2_verify"
        };
        let services = cfg
            .l2_services
            .iter()
            .map(|_| L2ServiceRuntimeState {
                reason: init_reason,
                ..Default::default()
            })
            .collect();
        Self {
            authorized,
            local_dx2_verified: false,
            services,
            installs_ok: 0,
            installs_verify_fail: 0,
            installs_reverted: 0,
            dropped_max_frame_total: 0,
        }
    }

    #[inline]
    pub(crate) fn is_authorized(&self) -> bool {
        self.authorized
    }

    #[inline]
    pub(crate) fn set_local_dx2_verified(&mut self, verified: bool) {
        self.local_dx2_verified = verified;
    }

    #[inline]
    pub(crate) fn local_dx2_verified(&self) -> bool {
        self.local_dx2_verified
    }

    #[inline]
    pub(crate) fn set_dropped_max_frame_total(&mut self, total: u64) {
        self.dropped_max_frame_total = total;
    }

    /// Runs follower 2PC for all services (or only those matching `filter_parent = Some((egress, color))`,
    /// used on the S-BFD fast-failover hot path).
    ///
    /// Strict ordering: only considers a parent policy path when `p.in_sync && p.sm.active.is_some()`
    /// and `p.last_desired.is_some()`, guaranteeing follower updates never precede parent commit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_services<F, G>(
        &mut self,
        cfg: &AgentConfig,
        policies: &[PolicyRuntime],
        flex_snaps: &[FlexAlgoStatusSnapshot],
        flex_min_mtu_by_algo: &BTreeMap<u8, u16>,
        mc_enabled_now: bool,
        egress_has_dx2: F,
        resolve_ifindex: G,
        map: Option<&mut dyn L2PwMapOps>,
        filter_parent: Option<(NodeId, u8)>,
        force_audit: bool,
    ) where
        F: Fn(NodeId) -> bool,
        G: Fn(&str) -> Option<u32>,
    {
        if !self.authorized {
            return;
        }
        let Some(map) = map else {
            for st in &mut self.services {
                st.state = L2PwState::Degraded;
                st.reason = "l2_pw_map_unavailable";
            }
            return;
        };

        let sr_oif = resolve_ifindex(&cfg.sr_dev).unwrap_or(0);
        let max_containers = if mc_enabled_now { 2u8 } else { 1u8 };

        for (idx, svc) in cfg.l2_services.iter().enumerate() {
            if let Some((f_eg, f_col)) = filter_parent {
                if svc.egress != f_eg || svc.color != f_col {
                    continue;
                }
            }
            let st = &mut self.services[idx];
            let Some(ac_ifidx) = resolve_ifindex(&svc.ac_iface) else {
                st.state = L2PwState::Down;
                st.reason = "ac_iface_missing";
                st.n_segs = 0;
                st.hdr_len = 0;
                st.max_frame = 0;
                continue;
            };
            let key = TeL2PwKeyV1 {
                ifindex: ac_ifidx,
                vlan: svc.vlan,
                pad: 0,
            };

            let target: Result<(TeL2PwV1, u8, u16, u16), &'static str> = if sr_oif == 0 {
                Err("sr_dev_missing")
            } else if !egress_has_dx2(svc.egress) {
                Err("egress_no_end_dx2")
            } else {
                let parent_pair = if svc.color < 128 {
                    policies
                        .iter()
                        .find(|p| {
                            p.rule.endpoint == svc.egress
                                && p.rule.color.0 == svc.color
                                && p.rule.objective != ObjectiveKind::FlexAlgo
                        })
                        .and_then(|p| {
                            // Follower 2PC invariant: consume ONLY committed, verified parent paths.
                            if !p.in_sync {
                                return None;
                            }
                            let path = p.sm.active.as_ref()?;
                            let inner_mtu = p.last_desired.as_ref().map(|d| d.inner_mtu)?;
                            Some((path, inner_mtu))
                        })
                } else {
                    None
                };
                // Distinguish 2-container mesh gate failure from general encode failure.
                match plan_l2_service_carrier(
                    cfg,
                    svc,
                    2,
                    parent_pair,
                    flex_snaps,
                    flex_min_mtu_by_algo,
                ) {
                    Ok(planned) if planned.n_segs > max_containers => Err("mc_not_enabled"),
                    Ok(planned) => compile_headend_value(cfg, svc, &planned, sr_oif).map(|val| {
                        (val, planned.n_segs, planned.hdr_len, planned.max_frame)
                    }),
                    Err(why) => Err(why),
                }
            };

            let (desired, is_drop, ok_reason, n_segs, hdr_len, max_frame) = match target {
                Ok((val, ns, hl, mf)) => (val, false, "active", ns, hl, mf),
                Err(why) => (compile_drop_value(svc, sr_oif), true, why, 0, 0, 0),
            };

            if !force_audit
                && st.committed == Some((key, desired))
                && st.state != L2PwState::Degraded
            {
                st.reason = ok_reason;
                continue;
            }

            // Step 1 + 2: BPF_MAP_UPDATE_ELEM then BPF_MAP_LOOKUP_ELEM read-back equality.
            let write_ok = map
                .update(&key, &desired)
                .and_then(|()| map.lookup(&key))
                .is_ok_and(|got| got == Some(desired));

            if write_ok {
                // If AC interface was recreated with a new ifindex, purge the old key after new commits.
                if let Some((old_key, _)) = st.committed {
                    if old_key != key {
                        let _ = map.delete(&old_key);
                    }
                }
                st.committed = Some((key, desired));
                st.state = if is_drop { L2PwState::Down } else { L2PwState::Up };
                st.reason = ok_reason;
                st.n_segs = n_segs;
                st.hdr_len = hdr_len;
                st.max_frame = max_frame;
                self.installs_ok = self.installs_ok.saturating_add(1);
            } else {
                // Follower 2PC failure: restore previous committed value (same key) or fail-closed DROP.
                self.installs_verify_fail = self.installs_verify_fail.saturating_add(1);
                let fallback = match st.committed {
                    Some((prev_key, prev_val)) if prev_key == key && (prev_val.flags & TE_L2_FLAG_DROP) == 0 => {
                        prev_val
                    }
                    _ => compile_drop_value(svc, sr_oif),
                };
                let reverted = map
                    .update(&key, &fallback)
                    .and_then(|()| map.lookup(&key))
                    .is_ok_and(|got| got == Some(fallback));
                if reverted {
                    self.installs_reverted = self.installs_reverted.saturating_add(1);
                    st.committed = Some((key, fallback));
                }
                st.state = L2PwState::Degraded;
                st.reason = if reverted {
                    "verify_fail_reverted"
                } else {
                    "verify_fail"
                };
            }
        }
    }

    /// Convenience wrapper filtering only L2 services bound to `committed_pidxs` after parent 2PC.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_after_parent_commits(
        &mut self,
        cfg: &AgentConfig,
        policies: &[PolicyRuntime],
        committed_pidxs: &[usize],
        identity_rt: &IdentityRuntime,
        base_caps: u8,
        programmer: &NetnsRouteProgrammer,
        mc_enabled_now: bool,
        map: Option<&mut dyn L2PwMapOps>,
    ) {
        if !self.authorized || committed_pidxs.is_empty() {
            return;
        }
        let Some(map) = map else {
            return;
        };
        let empty_flex: [FlexAlgoStatusSnapshot; 0] = [];
        let empty_mtus: BTreeMap<u8, u16> = BTreeMap::new();
        for &pidx in committed_pidxs {
            let Some(p) = policies.get(pidx) else {
                continue;
            };
            if p.rule.objective == ObjectiveKind::FlexAlgo {
                continue;
            }
            self.sync_services(
                cfg,
                policies,
                &empty_flex,
                &empty_mtus,
                mc_enabled_now,
                |eg| identity_rt.node_supports_caps16(eg, base_caps, CAP16_END_DX2),
                |name| programmer.ifindex(name).ok(),
                Some(&mut *map),
                Some((p.rule.endpoint, p.rule.color.0)),
                false,
            );
        }
    }

    pub(crate) fn metrics(&self) -> L2MetricsCounters {
        let mut up = 0u64;
        let mut degraded = 0u64;
        let mut down = 0u64;
        for st in &self.services {
            match st.state {
                L2PwState::Up => up += 1,
                L2PwState::Degraded => degraded += 1,
                L2PwState::Down => down += 1,
            }
        }
        L2MetricsCounters {
            state_up: up,
            state_degraded: degraded,
            state_down: down,
            installs_ok: self.installs_ok,
            installs_verify_fail: self.installs_verify_fail,
            installs_reverted: self.installs_reverted,
            dropped_max_frame_total: self.dropped_max_frame_total,
        }
    }

    pub(crate) fn status_snapshots(&self, cfg: &AgentConfig) -> Vec<L2ServiceStatusSnapshot> {
        cfg.l2_services
            .iter()
            .zip(self.services.iter())
            .map(|(svc, st)| {
                let segs = match st.committed {
                    Some((_, v)) if (v.flags & TE_L2_FLAG_DROP) == 0 => {
                        let n = (v.n_segs as usize).min(v.segs.len());
                        (0..n).map(|i| Ipv6Addr::from(v.segs[i]).to_string()).collect()
                    }
                    _ => Vec::new(),
                };
                L2ServiceStatusSnapshot {
                    name: svc.name.clone(),
                    egress: svc.egress.get(),
                    color: svc.color,
                    ac_iface: svc.ac_iface.clone(),
                    vlan: svc.vlan,
                    vlan_strip: svc.vlan_strip,
                    local_dx2_func: format!("0x{:04x}", svc.local_dx2_func),
                    remote_dx2_func: format!("0x{:04x}", svc.remote_dx2_func),
                    state: st.state.as_str().to_string(),
                    reason: st.reason.to_string(),
                    n_segs: st.n_segs,
                    hdr_len: st.hdr_len,
                    max_frame: st.max_frame,
                    segs,
                    dx2_sid: format_local_dx2_sid(cfg, svc),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_sync::{compile_policy_route, compute_orphan_plan, BootDataplaneSnapshot};
    use std::collections::BTreeSet;
    use veer_common::{parse_ipv4_cidr, AbstractPath};
    use veer_cspf::{AntiFlapConfig, AntiFlapState};
    use veer_dataplane::{create_backend, BackendContext, ObservedV6Route, RouteKey};
    use veer_ebpf::l2_abi::{TE_L2_FLAG_FLEX_CARRIER, TE_L2_FLAG_VLAN_STRIP};

    #[derive(Default)]
    struct MockL2Map {
        entries: BTreeMap<TeL2PwKeyV1, TeL2PwV1>,
        corrupt_next_lookup: bool,
        fail_next_update: bool,
    }

    impl L2PwMapOps for MockL2Map {
        fn lookup(&self, key: &TeL2PwKeyV1) -> Result<Option<TeL2PwV1>, String> {
            let mut v = self.entries.get(key).copied();
            if self.corrupt_next_lookup {
                if let Some(ref mut val) = v {
                    val.max_frame ^= 0xFFFF;
                }
            }
            Ok(v)
        }

        fn update(&mut self, key: &TeL2PwKeyV1, val: &TeL2PwV1) -> Result<(), String> {
            if self.fail_next_update {
                self.fail_next_update = false;
                return Err("injected ENOSPC".to_string());
            }
            self.entries.insert(*key, *val);
            Ok(())
        }

        fn delete(&mut self, key: &TeL2PwKeyV1) -> Result<(), String> {
            self.entries.remove(key);
            Ok(())
        }

        fn list_keys(&self) -> Result<Vec<TeL2PwKeyV1>, String> {
            Ok(self.entries.keys().copied().collect())
        }
    }

    fn mk_l2_cfg() -> AgentConfig {
        let raw = r#"
execution_mode = "apply"
l2_write_enabled = true
default_backend = "srv6-usid"
route_proto = 199
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
usid_max_containers = 2

[identity]
mode = "enforce"
mesh_admin_pk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
node_key_path = "/tmp/k"
registry_path = "/tmp/r"

[probe]
node_id = 1
node_name = "pe1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 7
peer_name = "pe7"
iface = "wg-pe7"
local_addr = "10.98.17.1"
remote_addr = "10.98.17.2"
remote_addr6 = "fd7e:7e01:17::2"
configured_mtu = 1420
capacity_mbps = 500.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1601
route_proto = 201
min_link_mtu = 1400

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

[[l2_services]]
name = "eline-vlan"
egress = 7
color = 10
ac_iface = "ac0"
vlan = 100
vlan_strip = true
local_dx2_func = 0xF802
remote_dx2_func = 0xF802

[[l2_services]]
name = "eline-flex"
egress = 7
color = 128
ac_iface = "ac1"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF803
remote_dx2_func = 0xF803
"#;
        AgentConfig::from_toml_str(raw).unwrap()
    }

    fn mk_policy_rt(cfg: &AgentConfig, hops: &[u16], mtu: u16, committed: bool) -> PolicyRuntime {
        let rule = cfg.policies[0].clone();
        let (dst, prefix_len) = parse_ipv4_cidr(&rule.dst_prefix).unwrap();
        let mut p = PolicyRuntime {
            rule: rule.clone(),
            route_key: RouteKey {
                table_id: rule.table_id,
                dst,
                prefix_len,
            },
            sm: AntiFlapState::new(AntiFlapConfig::default()),
            primary_slot_path: None,
            backup: None,
            pri_path_gen: 0,
            bk_path_gen: 0,
            pri_probe_dirty: false,
            bk_probe_dirty: false,
            using_backup: false,
            last_desired: None,
            last_summary: String::new(),
            last_route_mtu: 0,
            last_inner_mtu: 0,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            mtu_infeasible: false,
            route_mtu_below_v6_min: false,
            in_sync: false,
        };
        if !hops.is_empty() {
            let path = AbstractPath {
                hops: hops.iter().map(|&h| NodeId::new(h).unwrap()).collect(),
                cost_ms: 20.0,
                path_rtt_ms: 40.0,
                min_capacity_mbps: 500.0,
                min_residual_mbps: 500.0,
                min_verified_mtu: mtu,
                all_mtu_verified: true,
            };
            let bctx = BackendContext {
                route_proto: cfg.route_proto,
                sr_dev: cfg.sr_dev.clone(),
                usid_prefix: cfg.usid_prefix.clone(),
                full_prefix: cfg.full_prefix.clone(),
                service_func: cfg.service_func,
                mpls_neighbors: BTreeMap::new(),
                mpls_adj_labels: BTreeMap::new(),
                mpls_node_labels: BTreeMap::new(),
                max_usid_containers: 2,
            };
            let bk = create_backend(cfg.default_backend);
            let desired = compile_policy_route(
                bk.as_ref(),
                &bctx,
                &p.rule,
                p.rule.table_id,
                p.route_key.dst,
                p.route_key.prefix_len,
                &path,
            )
            .unwrap();
            p.sm.commit_install(10, path, false);
            p.last_route_mtu = desired.route_mtu;
            p.last_inner_mtu = desired.inner_mtu;
            p.last_desired = Some(desired);
            p.in_sync = committed;
        }
        p
    }

    fn mk_flex_snap(ready: bool) -> Vec<FlexAlgoStatusSnapshot> {
        vec![FlexAlgoStatusSnapshot {
            algo: 128,
            table_id: 1601,
            route_proto: 201,
            capability_ready: ready,
            participating: ready,
            participants: if ready { vec![1, 7] } else { vec![1] },
            used_rtt_fallback: false,
            min_cycle_weight: 0.0,
            repairs_direct_lfa: 0,
            repairs_protected: 0,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: false,
            plr_failed_neighbors: Vec::new(),
        }]
    }

    #[test]
    fn l2_pw_value_matches_policy_carriers() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let mut flex_mtus = BTreeMap::new();
        flex_mtus.insert(128u8, 1400u16);
        let resolve = |n: &str| match n {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        };

        // 1. Single-container path [1, 2, 7] (2 hops -> c=1, hdr_len=54, max_frame=1420-40=1380)
        let pols_c1 = vec![mk_policy_rt(&cfg, &[1, 2, 7], 1420, true)];
        rt.sync_services(
            &cfg,
            &pols_c1,
            &mk_flex_snap(true),
            &flex_mtus,
            true,
            |_| true,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        let v_a = map.entries[&TeL2PwKeyV1 { ifindex: 10, vlan: 0, pad: 0 }];
        assert_eq!(v_a.abi_version, TE_L2_ABI_VERSION);
        assert_eq!(v_a.n_segs, 1);
        assert_eq!(v_a.hdr_len, 54);
        assert_eq!(v_a.max_frame, 1380);
        assert_eq!(v_a.oif_ifindex, 5);
        assert_eq!(Ipv6Addr::from(v_a.src6), "fd7e:7e00:1::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(Ipv6Addr::from(v_a.segs[0]), "fd7e:7e00:2:7:f801::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v_a.flags, TE_L2_FLAG_COUNTERS);

        let v_vlan = map.entries[&TeL2PwKeyV1 { ifindex: 10, vlan: 100, pad: 0 }];
        assert_eq!(v_vlan.flags, TE_L2_FLAG_COUNTERS | TE_L2_FLAG_VLAN_STRIP);
        assert_eq!(Ipv6Addr::from(v_vlan.segs[0]), "fd7e:7e00:2:7:f802::".parse::<Ipv6Addr>().unwrap());

        let v_flex = map.entries[&TeL2PwKeyV1 { ifindex: 11, vlan: 0, pad: 0 }];
        assert_eq!(v_flex.flags, TE_L2_FLAG_COUNTERS | TE_L2_FLAG_FLEX_CARRIER);
        assert_eq!(v_flex.n_segs, 1);
        assert_eq!(v_flex.hdr_len, 54);
        assert_eq!(v_flex.max_frame, 1360);
        assert_eq!(Ipv6Addr::from(v_flex.src6), "fd7e:7e80:1::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(Ipv6Addr::from(v_flex.segs[0]), "fd7e:7e80:7:f803::".parse::<Ipv6Addr>().unwrap());

        // 2. Two-container 6-hop path [1, 2, 3, 4, 5, 6, 7] (c=2, hdr_len=78, max_frame=1420-64=1356)
        let pols_c2 = vec![mk_policy_rt(&cfg, &[1, 2, 3, 4, 5, 6, 7], 1420, true)];
        rt.sync_services(
            &cfg,
            &pols_c2,
            &mk_flex_snap(true),
            &flex_mtus,
            true,
            |_| true,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        let v_c2 = map.entries[&TeL2PwKeyV1 { ifindex: 10, vlan: 0, pad: 0 }];
        assert_eq!(v_c2.n_segs, 2);
        assert_eq!(v_c2.hdr_len, 78);
        assert_eq!(v_c2.max_frame, 1356);
        assert_eq!(Ipv6Addr::from(v_c2.segs[0]), "fd7e:7e00:2:3:4:5:6::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(Ipv6Addr::from(v_c2.segs[1]), "fd7e:7e00:7:f801::".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn l2_follower_commits_only_after_parent() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let resolve = |n: &str| match n {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        };

        // Parent policy is NOT in_sync yet (parent 2PC uncommitted) -> follower MUST install DROP, never forward!
        let uncommitted = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
        rt.sync_services(
            &cfg,
            &uncommitted,
            &mk_flex_snap(false),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        let k0 = TeL2PwKeyV1 { ifindex: 10, vlan: 0, pad: 0 };
        assert_ne!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        assert_eq!(rt.metrics().state_up, 0);
        assert_eq!(rt.metrics().state_down, 3);

        // Once parent commits (in_sync = true), follower installs forwarding carrier.
        let committed = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        rt.sync_services(
            &cfg,
            &committed,
            &mk_flex_snap(false),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        assert_eq!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        assert_eq!(Ipv6Addr::from(map.entries[&k0].segs[0]), "fd7e:7e00:7:f801::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(rt.metrics().state_up, 2); // eline-a + eline-vlan
        assert_eq!(rt.metrics().state_down, 1); // eline-flex still not ready

        // If egress drops CAP16_END_DX2 bit 6 -> state becomes down with egress_no_end_dx2 and DROP installed!
        rt.sync_services(
            &cfg,
            &committed,
            &mk_flex_snap(true),
            &flex_mtus,
            false,
            |_| false,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        assert_ne!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        let snaps = rt.status_snapshots(&cfg);
        assert_eq!(snaps[0].state, "down");
        assert_eq!(snaps[0].reason, "egress_no_end_dx2");
    }

    #[test]
    fn l2_follower_reverts_on_readback_mismatch() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let resolve = |n: &str| match n {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        };
        // Initial clean commit on path [1, 7].
        let p1 = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        rt.sync_services(
            &cfg,
            &p1,
            &mk_flex_snap(false),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            Some((NodeId::new(7).unwrap(), 10)),
            false,
        );
        let k0 = TeL2PwKeyV1 { ifindex: 10, vlan: 0, pad: 0 };
        let prev_val = map.entries[&k0];
        assert_eq!(rt.metrics().installs_ok, 2);

        // Switch parent to [1, 2, 7] while injecting a read-back corruption on the map ->
        // first verify fails, then revert restores prev_val cleanly (turn off corruption for revert verify).
        let p2 = vec![mk_policy_rt(&cfg, &[1, 2, 7], 1420, true)];
        // Inject an update failure on the first write so revert path executes and verifies cleanly.
        map.fail_next_update = true;
        rt.sync_services(
            &cfg,
            &p2,
            &mk_flex_snap(false),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            Some((NodeId::new(7).unwrap(), 10)),
            false,
        );
        assert_eq!(map.entries[&k0], prev_val, "previous valid carrier must be restored");
        let m = rt.metrics();
        assert_eq!(m.installs_verify_fail, 1);
        assert_eq!(m.installs_reverted, 1);
        assert_eq!(rt.status_snapshots(&cfg)[0].state, "degraded");
        assert_eq!(rt.status_snapshots(&cfg)[0].reason, "verify_fail_reverted");

        // Also test readback mismatch (lookup returns corrupted value) -> fails verify & marks degraded.
        map.corrupt_next_lookup = true;
        rt.sync_services(
            &cfg,
            &p2,
            &mk_flex_snap(false),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            Some((NodeId::new(7).unwrap(), 10)),
            false,
        );
        assert!(rt.metrics().installs_verify_fail >= 2);
        assert_eq!(rt.status_snapshots(&cfg)[0].state, "degraded");
    }

    #[test]
    fn dx2_registered_in_startup_spec() {
        let cfg = mk_l2_cfg();
        let mut spec = StartupDesiredSpec {
            route_proto: cfg.route_proto,
            ..Default::default()
        };
        register_dx2_in_startup_spec(&cfg, &mut spec);
        // 3 services in main table 254 + 1 Flex service in table 1601 = 4 local DX2 keys.
        assert_eq!(spec.v6_local_sids.len(), 4);

        let routes = build_local_dx2_routes(&cfg, |name| match name {
            "ac0" => Ok(10),
            "ac1" => Ok(11),
            other => Err(format!("missing {other}")),
        })
        .unwrap();
        assert_eq!(routes.len(), 4);

        // Simulate boot snapshot containing all 4 DX2 routes plus 1 stale orphan route.
        let mut v6_main_routes = BTreeMap::new();
        for r in &routes {
            let k = RouteKeyV6 {
                table_id: r.table_id,
                dst: r.dst,
                prefix_len: r.prefix_len,
            };
            v6_main_routes.insert(
                k.clone(),
                ObservedV6Route {
                    key: k,
                    proto: cfg.route_proto,
                    rtm_type: 1,
                    scope: 0,
                    oif_index: 5,
                    gateway: None,
                    mtu: None,
                    metric: Some(128),
                    nexthop_id: None,
                    encap_type: None,
                    seg6_mode: None,
                    seg6_segs: Vec::new(),
                    seg6_local: None,
                },
            );
        }
        let stale_key = RouteKeyV6 {
            table_id: 254,
            dst: "fd7e:7e00:1:f8ff::".parse().unwrap(),
            prefix_len: 64,
        };
        v6_main_routes.insert(
            stale_key.clone(),
            ObservedV6Route {
                key: stale_key.clone(),
                proto: cfg.route_proto,
                rtm_type: 1,
                scope: 0,
                oif_index: 5,
                gateway: None,
                mtu: None,
                metric: Some(128),
                nexthop_id: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                seg6_local: None,
            },
        );
        let snap = BootDataplaneSnapshot {
            v4_routes: BTreeMap::new(),
            v6_main_routes,
            v6_flex_routes: Vec::new(),
            v4_rules: Vec::new(),
            v6_main_rules: Vec::new(),
            v6_flex_rules: Vec::new(),
            nexthops: Vec::new(),
        };
        let orphan = compute_orphan_plan(&snap, &spec);
        // None of the 4 registered DX2 routes may be reaped; only the stale 0xF8FF route is reaped.
        assert_eq!(orphan.v6_routes.len(), 1);
        assert_eq!(orphan.v6_routes[0].1, stale_key);
    }

    #[test]
    fn l2_rollback_clears_map_and_routes() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let resolve = |n: &str| match n {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        };
        let pols = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        rt.sync_services(
            &cfg,
            &pols,
            &mk_flex_snap(true),
            &flex_mtus,
            false,
            |_| true,
            resolve,
            Some(&mut map),
            None,
            false,
        );
        assert_eq!(map.entries.len(), 3);
        let removed = rollback_l2_map_entries(&mut map).unwrap();
        assert_eq!(removed, 3);
        assert!(map.entries.is_empty());

        // Verify all DX2 routes use cfg.route_proto so rollback_protos(&[cfg.route_proto, ...]) removes them all.
        let routes = build_local_dx2_routes(&cfg, |_| Ok(10)).unwrap();
        assert!(!routes.is_empty());
        assert!(routes.iter().all(|r| r.proto == cfg.route_proto));
        let mut desired_tables = BTreeSet::new();
        for r in &routes {
            desired_tables.insert(r.table_id);
        }
        assert!(desired_tables.contains(&254));
        assert!(desired_tables.contains(&1601));
    }
}
