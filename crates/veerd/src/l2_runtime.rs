// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wave 4 PR 10 + Gate W4 Hardening: Route C L2 E-Line dataplane installation, follower 2PC,
//! hitless restart hold, stale-key pruning, per-AC `End.DX2` sync, `CAP16_END_DX2` gating,
//! and `--rollback` cleanup (`docs/plans/v0.7.0.md` §2.4).

use crate::compute::PolicyRuntime;
use crate::dataplane_sync::StartupDesiredSpec;
use crate::flex_runtime::{FlexAlgoStatusSnapshot, FLEX_RESTART_GRACE_S};
use crate::identity_rt::IdentityRuntime;
use crate::planner::{plan_l2_service_carrier, L2ServiceCompactStatus, PlannedL2Carrier};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::Arc;
use veer_common::{
    AgentConfig, ExecutionMode, IdentityMode, L2ServiceConfig, NodeId, ObjectiveKind,
    CAP16_END_DX2, CAP16_MULTI_CONTAINER,
};
use veer_dataplane::{
    encode_usid_carriers, flex_sid_64, DesiredV6Route, EncapSpecV6, NetnsRouteProgrammer,
    RouteActionV6, RouteKeyV6, Seg6LocalSpec,
};
use veer_ebpf::l2_abi::{
    TeL2PwKeyV1, TeL2PwV1, TE_L2_ABI_VERSION, TE_L2_FLAG_COUNTERS, TE_L2_FLAG_DROP,
    TE_L2_FLAG_VLAN_STRIP,
};

/// Bounded hitless restart hold window (seconds) preserving a pre-existing valid forwarding
/// entry in `te_l2_pw_map` while v3 state and parent policies converge after restart (`P1-1`).
/// Flex colors hold for `FLEX_RESTART_GRACE_S` instead, as long as their underlay routes are kept.
pub(crate) const L2_RESTART_HOLD_S: u64 = 15;

/// Consecutive DX2 verification failures required before clearing `CAP16_END_DX2` once verified (`P1-4`).
pub(crate) const DX2_CLEAR_DEBOUNCE_TICKS: u8 = 3;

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
    /// Writes every pair. On `Err` any subset may have been applied: the caller rewrites each
    /// element, and only a read-back proves a write either way.
    fn update_batch(&mut self, keys: &[TeL2PwKeyV1], vals: &[TeL2PwV1]) -> Result<(), String> {
        keys.iter()
            .zip(vals)
            .try_for_each(|(k, v)| self.update(k, v))
    }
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

    fn update_batch(&mut self, keys: &[TeL2PwKeyV1], vals: &[TeL2PwV1]) -> Result<(), String> {
        veer_ebpf::L2PwMap::update_batch(self, keys, vals)
    }

    fn list_keys(&self) -> Result<Vec<TeL2PwKeyV1>, String> {
        veer_ebpf::L2PwMap::list_keys(self)
    }
}

/// PW writes per `BPF_MAP_UPDATE_BATCH`, bounding the scratch buffers of one flush.
const L2_WRITE_BATCH: usize = 256;

/// Returns `false` when the caller must write every element itself: a lone write, no batch
/// support, or a batch that may have applied only part of its input.
fn try_batch(map: &mut dyn L2PwMapOps, keys: &[TeL2PwKeyV1], vals: &[TeL2PwV1]) -> bool {
    keys.len() > 1 && map.update_batch(keys, vals).is_ok()
}

/// 2PC install step: write (unless a batch already did) and then require read-back equality.
fn write_verified(
    map: &mut dyn L2PwMapOps,
    batched: bool,
    key: &TeL2PwKeyV1,
    val: &TeL2PwV1,
) -> bool {
    (batched || map.update(key, val).is_ok()) && map.lookup(key).is_ok_and(|got| got == Some(*val))
}

/// Status a service takes once its queued write reads back.
struct PendingWrite {
    idx: u16,
    is_drop: bool,
    state: L2PwState,
    reason: &'static str,
    n_segs: u8,
    hdr_len: u16,
    max_frame: u16,
}

/// Writes queued by one `sync_services` pass; `keys`, `vals` and `pending` are parallel.
#[derive(Default)]
struct WriteQueue {
    keys: Vec<TeL2PwKeyV1>,
    vals: Vec<TeL2PwV1>,
    pending: Vec<PendingWrite>,
    /// Every key already flushed, and the keys that committed services moved away from.
    written: Vec<TeL2PwKeyV1>,
    replaced: Vec<TeL2PwKeyV1>,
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

/// Returns `true` iff `veerd` is authorized to prune leftover keys from `te_l2_pw_map` when
/// `l2_services` was emptied to `[]` while `l2_write_enabled = true` in Apply mode (`P1-2`).
#[inline]
pub(crate) fn l2_empty_prune_authorized(
    cfg: &AgentConfig,
    effective_mode: ExecutionMode,
    stage0_end_dx2_verified: bool,
) -> bool {
    cfg.l2_services.is_empty()
        && cfg.l2_write_enabled
        && cfg.l2_pw_pin_dir.is_some()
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

/// Builds desired local egress `End.DX2` `/64` IPv6 routes for all services whose `ac_iface`
/// resolves, isolating missing ACs in `missing_acs` instead of aborting the whole PE (`P1-4`).
pub(crate) fn build_local_dx2_routes_partial<F>(
    cfg: &AgentConfig,
    resolve_ifindex: F,
) -> Result<(Vec<DesiredV6Route>, BTreeSet<String>), String>
where
    F: Fn(&str) -> Result<u32, String>,
{
    let mut routes = Vec::with_capacity(cfg.l2_services.len() * 2);
    let mut missing_acs = BTreeSet::new();
    for svc in &cfg.l2_services {
        let Ok(ac_oif) = resolve_ifindex(&svc.ac_iface) else {
            missing_acs.insert(svc.ac_iface.clone());
            continue;
        };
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
    Ok((routes, missing_acs))
}

/// Outcome of per-AC verify-first `End.DX2` synchronization (`P1-4` + `P2-1`).
#[derive(Debug, Clone, Default)]
pub(crate) struct Dx2SyncOutcome {
    pub(crate) verified_routes: usize,
    pub(crate) installed_routes: usize,
    pub(crate) failed_routes: usize,
    pub(crate) missing_acs: BTreeSet<String>,
}

impl Dx2SyncOutcome {
    /// True iff all present ACs have verified `End.DX2` routes (with at least one verified route).
    #[inline]
    pub(crate) fn present_acs_ready(&self) -> bool {
        self.verified_routes > 0 && self.failed_routes == 0
    }
}

/// Verify-first per-AC `End.DX2` route synchronization (`P1-4`, `P2-1`, `P2-8`):
/// 1. Refreshes netns ifindices and skips missing ACs individually (never fails unaffected PWs).
/// 2. Batch-verifies all desired routes in a single netlink dump FIRST; installs ONLY mismatched
///    or missing routes (0 netlink writes on steady 10 s audits).
/// 3. Honors `nf_frozen` by skipping writes while frozen.
pub(crate) fn sync_local_dx2_routes(
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
    nf_frozen: bool,
) -> Dx2SyncOutcome {
    let _ = programmer.refresh_if_indices();
    let (routes, missing_acs) =
        match build_local_dx2_routes_partial(cfg, |name| programmer.ifindex(name)) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("WARN L2 End.DX2 build failed: {e}");
                return Dx2SyncOutcome {
                    verified_routes: 0,
                    installed_routes: 0,
                    failed_routes: cfg.l2_services.len().max(1),
                    missing_acs: BTreeSet::new(),
                };
            }
        };
    if routes.is_empty() {
        return Dx2SyncOutcome {
            verified_routes: 0,
            installed_routes: 0,
            failed_routes: 0,
            missing_acs,
        };
    }

    // Step 1 (P2-1): Verify first in a single netlink dump so steady audits do 0 writes.
    let initial_checks = programmer.verify_v6_routes_batch(&routes);
    let mut verified = 0usize;
    let mut to_install: Vec<&DesiredV6Route> = Vec::new();
    for (r, res) in routes.iter().zip(initial_checks) {
        if res.is_ok() {
            verified += 1;
        } else {
            to_install.push(r);
        }
    }
    if to_install.is_empty() || nf_frozen {
        return Dx2SyncOutcome {
            verified_routes: verified,
            installed_routes: 0,
            failed_routes: to_install.len(),
            missing_acs,
        };
    }

    // Step 2: Install ONLY mismatched/missing routes, then batch-verify ONLY that subset.
    let mut installed_subset: Vec<DesiredV6Route> = Vec::with_capacity(to_install.len());
    let mut failed = 0usize;
    for r in to_install {
        if let Err(e) = programmer.install_v6_route(r) {
            eprintln!("WARN L2 End.DX2 install {}/{}: {e}", r.dst, r.prefix_len);
            failed += 1;
        } else {
            installed_subset.push(r.clone());
        }
    }
    let mut installed_ok = 0usize;
    if !installed_subset.is_empty() {
        let rechecks = programmer.verify_v6_routes_batch(&installed_subset);
        for (r, res) in installed_subset.iter().zip(rechecks) {
            match res {
                Ok(()) => {
                    verified += 1;
                    installed_ok += 1;
                }
                Err(e) => {
                    eprintln!("WARN L2 End.DX2 verify {}/{}: {e}", r.dst, r.prefix_len);
                    failed += 1;
                }
            }
        }
    }
    Dx2SyncOutcome {
        verified_routes: verified,
        installed_routes: installed_ok,
        failed_routes: failed,
        missing_acs,
    }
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

/// Compiles an active `TeL2PwV1` BPF map value from a planned carrier. `src6` is the
/// precomputed [`l2_tunnel_src6`] of `svc`, `None` if it did not parse.
pub(crate) fn compile_headend_value(
    svc: &L2ServiceConfig,
    planned: &PlannedL2Carrier,
    sr_oif: u32,
    src6: Option<[u8; 16]>,
) -> Result<TeL2PwV1, &'static str> {
    if planned.segs.is_empty() || planned.segs.len() > 2 || sr_oif == 0 {
        return Err("invalid_l2_carrier");
    }
    let src6 = src6.ok_or("invalid_src6")?;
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
        src6,
        segs,
    })
}

/// Whether a pinned carrier still delivers where `svc` now points: color, VLAN handling, and the
/// egress and DX2 function of its final segment. The transit path may be anything. A carrier that
/// does not match is never held, or a moved or reassigned AC would keep feeding the old one.
fn pinned_carrier_matches(cfg: &AgentConfig, svc: &L2ServiceConfig, val: &TeL2PwV1) -> bool {
    if val.color != svc.color || ((val.flags & TE_L2_FLAG_VLAN_STRIP) != 0) != svc.vlan_strip {
        return false;
    }
    let Some(last) = usize::from(val.n_segs)
        .checked_sub(1)
        .and_then(|i| val.segs.get(i))
    else {
        return false;
    };
    if svc.color >= 128 {
        return val.n_segs == 1
            && cfg
                .flex_algos
                .iter()
                .find(|f| f.algo == svc.color)
                .is_some_and(|fa| {
                    flex_sid_64(&fa.ula_prefix, svc.egress, svc.remote_dx2_func)
                        .is_ok_and(|(sid, _)| *last == sid.octets())
                });
    }
    // Block, egress, function: the last two used uSIDs of the last container are those two.
    let Ok(direct) = encode_usid_carriers(&cfg.usid_prefix, &[svc.egress], svc.remote_dx2_func)
    else {
        return false;
    };
    let direct = direct[0].octets();
    last[..4] == direct[..4]
        && last
            .chunks(2)
            .rposition(|usid| usid != [0, 0])
            .is_some_and(|i| i >= 3 && last[2 * i - 2..2 * i + 2] == direct[4..8])
}

/// Compiles a fail-closed drop entry (`TE_L2_FLAG_DROP`) so customer frames on a configured PW
/// are never passed up to the local host stack while the PW is down or degraded.
pub(crate) fn compile_drop_value(color: u8, sr_oif: u32) -> TeL2PwV1 {
    TeL2PwV1 {
        abi_version: TE_L2_ABI_VERSION,
        flags: TE_L2_FLAG_DROP | TE_L2_FLAG_COUNTERS,
        n_segs: 1,
        color,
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

/// Computes the exact expected key set and VLAN-only AC set (`P1-2` + `P2-16`).
/// Every VLAN-only AC (has `vlan > 0` services, no port-mode `vlan == 0` service) receives a
/// fail-closed `(ac_ifidx, 0)` DROP sentinel so untagged/unknown-VLAN frames never enter the host stack.
fn expected_keys_and_vlan_only_acs<G>(
    cfg: &AgentConfig,
    resolve_ifindex: &G,
) -> (BTreeSet<TeL2PwKeyV1>, BTreeSet<u32>)
where
    G: Fn(&str) -> Option<u32>,
{
    let mut expected = BTreeSet::new();
    let mut has_port = BTreeSet::new();
    let mut has_vlan = BTreeSet::new();
    for svc in &cfg.l2_services {
        if let Some(ifidx) = resolve_ifindex(&svc.ac_iface) {
            expected.insert(TeL2PwKeyV1 {
                ifindex: ifidx,
                vlan: svc.vlan,
                pad: 0,
            });
            if svc.vlan == 0 {
                has_port.insert(ifidx);
            } else {
                has_vlan.insert(ifidx);
            }
        }
    }
    let mut vlan_only = BTreeSet::new();
    for ifidx in has_vlan {
        if !has_port.contains(&ifidx) {
            vlan_only.insert(ifidx);
            expected.insert(TeL2PwKeyV1 {
                ifindex: ifidx,
                vlan: 0,
                pad: 0,
            });
        }
    }
    (expected, vlan_only)
}

/// Context passed into `L2Runtime::sync_services` (avoids wide positional parameter lists).
pub(crate) struct L2SyncCtx<'a> {
    pub(crate) cfg: &'a AgentConfig,
    pub(crate) policies: &'a [PolicyRuntime],
    pub(crate) flex_snaps: &'a [FlexAlgoStatusSnapshot],
    pub(crate) flex_min_mtu_by_algo: &'a BTreeMap<u8, u16>,
    pub(crate) flex_ok_algos: &'a BTreeSet<u8>,
    pub(crate) mc_enabled_now: bool,
    pub(crate) nf_frozen: bool,
    pub(crate) mono_s: u64,
    pub(crate) filter_parents: Option<&'a [(NodeId, u8)]>,
    pub(crate) force_audit: bool,
}

#[derive(Debug, Clone)]
struct L2ServiceRuntimeState {
    committed: Option<(TeL2PwKeyV1, TeL2PwV1)>,
    restart_hold_until_s: u64,
    state: L2PwState,
    reason: &'static str,
    n_segs: u8,
    hdr_len: u16,
    max_frame: u16,
    /// The unverified Flex route was logged. Kept apart from `reason`, which a restart hold or a
    /// failed write overwrites.
    flex_warned: bool,
}

// 1,792 PWs * <= 128 B = <= 224 KiB total (zero per-PW heap Strings).
const _: () = assert!(std::mem::size_of::<L2ServiceRuntimeState>() <= 128);

impl L2ServiceRuntimeState {
    /// The fields whose change bumps `status_gen`.
    #[allow(clippy::type_complexity)]
    fn visible(
        &self,
    ) -> (
        L2PwState,
        &'static str,
        u8,
        u16,
        u16,
        Option<(TeL2PwKeyV1, TeL2PwV1)>,
    ) {
        (
            self.state,
            self.reason,
            self.n_segs,
            self.hdr_len,
            self.max_frame,
            self.committed,
        )
    }
}

impl Default for L2ServiceRuntimeState {
    fn default() -> Self {
        Self {
            committed: None,
            restart_hold_until_s: 0,
            state: L2PwState::Down,
            reason: "initializing",
            n_segs: 0,
            hdr_len: 0,
            max_frame: 0,
            flex_warned: false,
        }
    }
}

/// Unique ifindices of the configured ACs that currently resolve.
fn ac_ifindices(cfg: &AgentConfig, resolve_ifindex: impl Fn(&str) -> Option<u32>) -> BTreeSet<u32> {
    cfg.l2_services
        .iter()
        .filter_map(|svc| resolve_ifindex(&svc.ac_iface))
        .collect()
}

/// Maps each ifindex to "has a TCX ingress program". A failed query is omitted (unknown).
fn collect_tcx_attached(
    ifindices: &BTreeSet<u32>,
    query: impl Fn(u32) -> Result<Vec<u32>, String>,
) -> BTreeMap<u32, bool> {
    ifindices
        .iter()
        .filter_map(|&i| query(i).ok().map(|progs| (i, !progs.is_empty())))
        .collect()
}

/// Stateful Route C L2 E-Line follower controller maintaining per-PW 2PC state, hitless restart
/// hold (`P1-1`), stale-key pruning (`P1-2`), VLAN-only AC DROP sentinels (`P2-16`), compact
/// cached `/v1/l2` status snapshots (`P2-2`), and constant-cardinality Prometheus counters.
pub(crate) struct L2Runtime {
    authorized: bool,
    local_dx2_verified: bool,
    dx2_consecutive_fail_ticks: u8,
    services: Vec<L2ServiceRuntimeState>,
    /// Service indices by parent `(egress, color)`, and tunnel source by color. Built once:
    /// the config is immutable for the life of the runtime.
    by_parent: BTreeMap<(NodeId, u8), Vec<u16>>,
    src6_by_color: BTreeMap<u8, Option<[u8; 16]>>,
    vlan_drop_committed: BTreeMap<u32, TeL2PwV1>,
    /// Last known TCX verdict per AC ifindex. Kept apart from `state`/`reason`, which a DROP,
    /// freeze or verify failure overwrites.
    tcx_attached: BTreeMap<u32, bool>,
    tcx_query_failing: bool,
    installs_ok: u64,
    installs_verify_fail: u64,
    installs_reverted: u64,
    dropped_max_frame_total: u64,
    status_gen: u64,
    cached_statuses_gen: u64,
    cached_statuses: Arc<[L2ServiceCompactStatus]>,
    /// `flex_route_unverified` lines logged.
    #[cfg(test)]
    flex_warnings: usize,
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
        let mut by_parent: BTreeMap<(NodeId, u8), Vec<u16>> = BTreeMap::new();
        let mut src6_by_color = BTreeMap::new();
        for (idx, svc) in cfg.l2_services.iter().enumerate() {
            // `L2_MAX_SERVICES` is far below `u16::MAX`.
            by_parent
                .entry((svc.egress, svc.color))
                .or_default()
                .push(idx as u16);
            src6_by_color
                .entry(svc.color)
                .or_insert_with(|| l2_tunnel_src6(cfg, svc).ok().map(|a| a.octets()));
        }
        Self {
            authorized,
            local_dx2_verified: false,
            dx2_consecutive_fail_ticks: 0,
            services,
            by_parent,
            src6_by_color,
            vlan_drop_committed: BTreeMap::new(),
            tcx_attached: BTreeMap::new(),
            tcx_query_failing: false,
            installs_ok: 0,
            installs_verify_fail: 0,
            installs_reverted: 0,
            dropped_max_frame_total: 0,
            status_gen: 1,
            cached_statuses_gen: 0,
            cached_statuses: Arc::from([]),
            #[cfg(test)]
            flex_warnings: 0,
        }
    }

    #[inline]
    pub(crate) fn is_authorized(&self) -> bool {
        self.authorized
    }

    #[inline]
    pub(crate) fn local_dx2_verified(&self) -> bool {
        self.local_dx2_verified
    }

    /// Applies a per-AC `End.DX2` sync outcome with debounce (`P1-4`):
    /// - Keeps `CAP16_END_DX2` active while all present ACs verify (`verified_routes > 0 && failed_routes == 0`).
    /// - Requires `DX2_CLEAR_DEBOUNCE_TICKS` (3) consecutive failed ticks before clearing once active,
    ///   preventing a single transient netlink dump error from taking down all PWs.
    pub(crate) fn record_dx2_sync_outcome(&mut self, outcome: &Dx2SyncOutcome) -> bool {
        if outcome.present_acs_ready() {
            self.dx2_consecutive_fail_ticks = 0;
            self.local_dx2_verified = true;
        } else if self.local_dx2_verified {
            self.dx2_consecutive_fail_ticks = self.dx2_consecutive_fail_ticks.saturating_add(1);
            if self.dx2_consecutive_fail_ticks >= DX2_CLEAR_DEBOUNCE_TICKS {
                self.local_dx2_verified = false;
            }
        }
        self.local_dx2_verified
    }

    #[inline]
    pub(crate) fn set_dropped_max_frame_total(&mut self, total: u64) {
        self.dropped_max_frame_total = total;
    }

    /// Queries TCX ingress attachment for every configured AC from inside the target netns
    /// (ifindices are netns-local). One short-lived thread per call; audit paths only.
    pub(crate) fn query_ac_tcx(
        &mut self,
        cfg: &AgentConfig,
        ns: &veer_common::NetnsHandle,
        resolve_ifindex: impl Fn(&str) -> Option<u32>,
    ) -> BTreeMap<u32, bool> {
        let ifindices = ac_ifindices(cfg, resolve_ifindex);
        if ifindices.is_empty() {
            return BTreeMap::new();
        }
        let res = ns.run(move || {
            Ok(collect_tcx_attached(
                &ifindices,
                veer_ebpf::query_tcx_ingress_progs,
            ))
        });
        self.record_tcx_query(res)
    }

    /// A failed netns query reads as unknown for every AC and warns once per failure streak.
    fn record_tcx_query(
        &mut self,
        res: Result<BTreeMap<u32, bool>, String>,
    ) -> BTreeMap<u32, bool> {
        match res {
            Ok(attached) => {
                self.tcx_query_failing = false;
                attached
            }
            Err(e) => {
                if !self.tcx_query_failing {
                    eprintln!("WARN L2 E-Line: TCX attach audit failed: {e}");
                    self.tcx_query_failing = true;
                }
                BTreeMap::new()
            }
        }
    }

    /// Seeds `committed` from an already-populated pinned `te_l2_pw_map` at startup so `veerd`
    /// restarts in Apply mode are hitless (`P1-1`), and prunes stale keys belonging to removed or
    /// reconfigured services (`P1-2`).
    pub(crate) fn seed_from_pinned_map<G>(
        &mut self,
        cfg: &AgentConfig,
        resolve_ifindex: G,
        map: &mut dyn L2PwMapOps,
        mono_s: u64,
    ) -> usize
    where
        G: Fn(&str) -> Option<u32>,
    {
        if !self.authorized {
            return 0;
        }
        let mut seeded = 0usize;
        for (idx, svc) in cfg.l2_services.iter().enumerate() {
            let Some(ac_ifidx) = resolve_ifindex(&svc.ac_iface) else {
                continue;
            };
            let key = TeL2PwKeyV1 {
                ifindex: ac_ifidx,
                vlan: svc.vlan,
                pad: 0,
            };
            if let Ok(Some(val)) = map.lookup(&key) {
                if val.abi_version == TE_L2_ABI_VERSION
                    && (val.flags & TE_L2_FLAG_DROP) == 0
                    && val.n_segs >= 1
                    && val.n_segs <= 2
                    && pinned_carrier_matches(cfg, svc, &val)
                {
                    let st = &mut self.services[idx];
                    st.committed = Some((key, val));
                    let hold_s = if svc.color >= 128 {
                        FLEX_RESTART_GRACE_S
                    } else {
                        L2_RESTART_HOLD_S
                    };
                    st.restart_hold_until_s = mono_s.saturating_add(hold_s);
                    st.state = L2PwState::Degraded;
                    st.reason = "restart_hold";
                    st.n_segs = val.n_segs;
                    st.hdr_len = val.hdr_len;
                    st.max_frame = val.max_frame;
                    seeded += 1;
                }
            }
        }
        if seeded > 0 {
            self.status_gen = self.status_gen.wrapping_add(1);
        }
        self.prune_stale_map_keys(cfg, &resolve_ifindex, map);
        seeded
    }

    /// Invalidates all cached committed entries when the pinned `te_l2_pw_map` inode changes
    /// (`attach-l2pw.sh` reload) so the next sync immediately repopulates the fresh map (`P1-3`).
    pub(crate) fn on_map_reloaded(&mut self) {
        for st in &mut self.services {
            st.committed = None;
            st.restart_hold_until_s = 0;
        }
        self.vlan_drop_committed.clear();
        self.status_gen = self.status_gen.wrapping_add(1);
    }

    /// Deletes any key in `te_l2_pw_map` that does not match a currently configured service
    /// (or an expected VLAN-only AC `(ifindex, 0)` DROP sentinel) (`P1-2`).
    pub(crate) fn prune_stale_map_keys<G>(
        &mut self,
        cfg: &AgentConfig,
        resolve_ifindex: &G,
        map: &mut dyn L2PwMapOps,
    ) -> usize
    where
        G: Fn(&str) -> Option<u32>,
    {
        let (expected, _) = expected_keys_and_vlan_only_acs(cfg, resolve_ifindex);
        let Ok(keys) = map.list_keys() else {
            return 0;
        };
        let mut removed = 0usize;
        for k in keys {
            if !expected.contains(&k) && map.delete(&k).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Runs follower 2PC for all services (or only those matching `filter_parents`, used on the
    /// S-BFD fast-failover hot path).
    ///
    /// Invariants enforced:
    /// - Consumes ONLY committed, verified parent paths (`p.in_sync && p.sm.active.is_some()`).
    /// - Preserves seeded pre-restart carriers during the restart hold (`P1-1`).
    /// - On `force_audit`, reads back FIRST and skips redundant `update` + counter bumps (`P2-1`),
    ///   prunes stale keys (`P1-2`), and detects detached TCX programs (`P2-3`).
    /// - Never fails open on DROP verification error (`P2-5`), restores state/sizes on skip (`P2-6`),
    ///   gates `c=2` on committed path nodes (`P2-7`), respects `nf_frozen` (`P2-8`), requires
    ///   verified Flex install + route (`P2-9`), and installs VLAN-only `(ac, 0)` DROP sentinels (`P2-16`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_services<F, M, R, G, H>(
        &mut self,
        ctx: &L2SyncCtx<'_>,
        egress_has_dx2: F,
        node_supports_mc: M,
        flex_has_route: R,
        resolve_ifindex: G,
        ac_has_tcx: H,
        map: Option<&mut dyn L2PwMapOps>,
    ) where
        F: Fn(NodeId) -> bool,
        M: Fn(NodeId) -> bool,
        R: Fn(u8, NodeId) -> bool,
        G: Fn(&str) -> Option<u32>,
        H: Fn(u32) -> Option<bool>,
    {
        if !self.authorized {
            return;
        }
        let Some(map) = map else {
            let mut changed = false;
            for st in &mut self.services {
                if st.state != L2PwState::Degraded || st.reason != "l2_pw_map_unavailable" {
                    st.state = L2PwState::Degraded;
                    st.reason = "l2_pw_map_unavailable";
                    changed = true;
                }
            }
            if changed {
                self.status_gen = self.status_gen.wrapping_add(1);
            }
            return;
        };

        let cfg = ctx.cfg;
        let sr_oif = resolve_ifindex(&cfg.sr_dev).unwrap_or(0);
        let mut any_status_changed = false;

        // Config order, each service once.
        let selected: Option<Vec<u16>> = ctx.filter_parents.map(|parents| {
            let mut v: Vec<u16> = parents
                .iter()
                .filter_map(|p| self.by_parent.get(p))
                .flatten()
                .copied()
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        });
        // The first non-Flex policy of an `(endpoint, color)` is the parent.
        let mut parent_policy: BTreeMap<(NodeId, u8), &PolicyRuntime> = BTreeMap::new();
        for p in ctx.policies {
            if p.rule.objective != ObjectiveKind::FlexAlgo {
                parent_policy
                    .entry((p.rule.endpoint, p.rule.color.0))
                    .or_insert(p);
            }
        }
        let mut queue = WriteQueue::default();

        for n in 0..selected.as_ref().map_or(cfg.l2_services.len(), Vec::len) {
            let idx = selected.as_ref().map_or(n, |s| usize::from(s[n]));
            let svc = &cfg.l2_services[idx];
            let st = &mut self.services[idx];
            let prev_vis = st.visible();

            let Some(ac_ifidx) = resolve_ifindex(&svc.ac_iface) else {
                st.state = L2PwState::Down;
                st.reason = "ac_iface_missing";
                st.n_segs = 0;
                st.hdr_len = 0;
                st.max_frame = 0;
                if prev_vis != st.visible() {
                    any_status_changed = true;
                }
                continue;
            };
            let key = TeL2PwKeyV1 {
                ifindex: ac_ifidx,
                vlan: svc.vlan,
                pad: 0,
            };

            // P2-3: only an audit refreshes the verdict, and an unknown result keeps it.
            if ctx.force_audit {
                if let Some(attached) = ac_has_tcx(ac_ifidx) {
                    self.tcx_attached.insert(ac_ifidx, attached);
                }
            }
            let tcx_detached = self.tcx_attached.get(&ac_ifidx) == Some(&false);

            let target: Result<(TeL2PwV1, u8, u16, u16), &'static str> = if sr_oif == 0 {
                Err("sr_dev_missing")
            } else if !egress_has_dx2(svc.egress) {
                Err("egress_no_end_dx2")
            } else if svc.color >= 128
                && (!ctx.flex_ok_algos.contains(&svc.color)
                    || !flex_has_route(svc.color, svc.egress))
            {
                Err("flex_route_unverified")
            } else {
                let parent_pair = if svc.color < 128 {
                    parent_policy.get(&(svc.egress, svc.color)).and_then(|p| {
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
                // P2-7: Allow c=2 if either mesh-wide mc_enabled_now holds OR every node on the
                // committed parent path advertises CAP16_MULTI_CONTAINER (prevents dead unrelated
                // neighbors from downing a live c=2 PW while the L3 parent keeps forwarding).
                let path_mc_ok = ctx.mc_enabled_now
                    || parent_pair
                        .is_some_and(|(path, _)| path.hops.iter().all(|&h| node_supports_mc(h)));
                let max_containers = if path_mc_ok { 2u8 } else { 1u8 };
                match plan_l2_service_carrier(
                    cfg,
                    svc,
                    2,
                    parent_pair,
                    ctx.flex_snaps,
                    ctx.flex_min_mtu_by_algo,
                ) {
                    Ok(planned) if planned.n_segs > max_containers => Err("mc_not_enabled"),
                    Ok(planned) => {
                        let src6 = self.src6_by_color.get(&svc.color).copied().flatten();
                        compile_headend_value(svc, &planned, sr_oif, src6)
                            .map(|val| (val, planned.n_segs, planned.hdr_len, planned.max_frame))
                    }
                    Err(why) => Err(why),
                }
            };

            // P1-1: Hitless restart hold preserves a valid pre-restart forwarding carrier while
            // v3 state and parent policies (or Flex routes) converge, within the hold window.
            if target.is_err()
                && st.restart_hold_until_s > 0
                && ctx.mono_s < st.restart_hold_until_s
            {
                if let Some((ckey, cval)) = st.committed {
                    if ckey == key && (cval.flags & TE_L2_FLAG_DROP) == 0 {
                        st.state = L2PwState::Degraded;
                        st.reason = if tcx_detached {
                            "tcx_detached"
                        } else {
                            "restart_hold"
                        };
                        st.n_segs = cval.n_segs;
                        st.hdr_len = cval.hdr_len;
                        st.max_frame = cval.max_frame;
                        if prev_vis != st.visible() {
                            any_status_changed = true;
                        }
                        continue;
                    }
                }
            }
            if target.is_ok() || ctx.mono_s >= st.restart_hold_until_s {
                st.restart_hold_until_s = 0;
            }
            // One line per transition, and none while a restart hold keeps the old carrier.
            let flex_unverified = matches!(target, Err("flex_route_unverified"));
            if flex_unverified && !st.flex_warned {
                #[cfg(test)]
                {
                    self.flex_warnings += 1;
                }
                eprintln!(
                    "WARN L2 E-Line '{}': flex_route_unverified (algo {} verified={}, route to {}={})",
                    svc.name,
                    svc.color,
                    ctx.flex_ok_algos.contains(&svc.color),
                    svc.egress,
                    flex_has_route(svc.color, svc.egress),
                );
            }
            st.flex_warned = flex_unverified;

            let (desired, is_drop, ok_reason, n_segs, hdr_len, max_frame) = match target {
                Ok((val, ns, hl, mf)) => (val, false, "active", ns, hl, mf),
                Err(why) => (compile_drop_value(svc.color, sr_oif), true, why, 0, 0, 0),
            };

            let target_state = if is_drop {
                L2PwState::Down
            } else if tcx_detached {
                L2PwState::Degraded
            } else {
                L2PwState::Up
            };
            let target_reason = if !is_drop && tcx_detached {
                "tcx_detached"
            } else {
                ok_reason
            };

            // P2-1 + P2-6: Skip steady-state writes when committed matches desired (on force_audit,
            // verify-first via lookup and write ONLY on real drift; always restore state/sizes).
            let already_in_sync = st.committed == Some((key, desired))
                && (st.state != L2PwState::Degraded
                    || st.reason == "tcx_detached"
                    || st.reason == "restart_hold"
                    || st.reason == "nf_frozen")
                && (!ctx.force_audit || map.lookup(&key).is_ok_and(|got| got == Some(desired)));
            if already_in_sync {
                st.state = target_state;
                st.reason = target_reason;
                st.n_segs = n_segs;
                st.hdr_len = hdr_len;
                st.max_frame = max_frame;
                if prev_vis != st.visible() {
                    any_status_changed = true;
                }
                continue;
            }

            // P2-8: While nf_hooks_lwtunnel freezes dataplane writes, skip non-DROP forwarding
            // mutations while still allowing fail-closed DROP installation.
            if ctx.nf_frozen && !is_drop {
                st.state = L2PwState::Degraded;
                st.reason = "nf_frozen";
                if prev_vis != st.visible() {
                    any_status_changed = true;
                }
                continue;
            }

            queue.keys.push(key);
            queue.vals.push(desired);
            queue.pending.push(PendingWrite {
                idx: idx as u16,
                is_drop,
                state: target_state,
                reason: target_reason,
                n_segs,
                hdr_len,
                max_frame,
            });
            if queue.pending.len() == L2_WRITE_BATCH {
                any_status_changed |= self.flush_writes(cfg, sr_oif, map, &mut queue);
            }
        }
        any_status_changed |= self.flush_writes(cfg, sr_oif, map, &mut queue);

        // An AC recreated under a new ifindex leaves its old key behind. Delete it only after
        // every write, and never a key that now holds another entry (swapped ifindexes).
        if !queue.replaced.is_empty() {
            let mut live: BTreeSet<TeL2PwKeyV1> = queue.written.iter().copied().collect();
            live.extend(
                self.services
                    .iter()
                    .filter_map(|st| st.committed.map(|c| c.0)),
            );
            live.extend(self.vlan_drop_committed.keys().map(|&ifindex| TeL2PwKeyV1 {
                ifindex,
                vlan: 0,
                pad: 0,
            }));
            for old_key in queue.replaced.iter().filter(|k| !live.contains(k)) {
                let _ = map.delete(old_key);
            }
        }

        // P2-16 + P1-2: On full syncs (not parent-filtered fast paths), maintain fail-closed
        // `(ac, 0)` DROP sentinels on VLAN-only ACs and prune stale keys during audits.
        if ctx.filter_parents.is_none() {
            // A recreated AC gets a new ifindex and starts as unknown.
            let live_acs = ac_ifindices(cfg, &resolve_ifindex);
            self.tcx_attached.retain(|ac, _| live_acs.contains(ac));
            let (expected, vlan_only_acs) = expected_keys_and_vlan_only_acs(cfg, &resolve_ifindex);
            self.vlan_drop_committed
                .retain(|ac, _| vlan_only_acs.contains(ac));
            let drop_val = compile_drop_value(0, sr_oif);
            let mut keys = Vec::new();
            for ac_ifidx in vlan_only_acs {
                let key = TeL2PwKeyV1 {
                    ifindex: ac_ifidx,
                    vlan: 0,
                    pad: 0,
                };
                let ok_cached = self.vlan_drop_committed.get(&ac_ifidx) == Some(&drop_val)
                    && (!ctx.force_audit
                        || map.lookup(&key).is_ok_and(|got| got == Some(drop_val)));
                if !ok_cached {
                    keys.push(key);
                }
            }
            let vals = vec![drop_val; keys.len().min(L2_WRITE_BATCH)];
            for chunk in keys.chunks(L2_WRITE_BATCH) {
                let batched = try_batch(map, chunk, &vals[..chunk.len()]);
                for key in chunk {
                    if write_verified(map, batched, key, &drop_val) {
                        self.vlan_drop_committed.insert(key.ifindex, drop_val);
                    }
                }
            }
            if ctx.force_audit {
                if let Ok(keys) = map.list_keys() {
                    for k in keys {
                        if !expected.contains(&k) {
                            let _ = map.delete(&k);
                        }
                    }
                }
            }
        }

        if any_status_changed {
            self.status_gen = self.status_gen.wrapping_add(1);
        }
    }

    /// Writes the queued entries, then commits each one only once its read-back matches.
    /// Returns whether any status changed.
    fn flush_writes(
        &mut self,
        cfg: &AgentConfig,
        sr_oif: u32,
        map: &mut dyn L2PwMapOps,
        queue: &mut WriteQueue,
    ) -> bool {
        let batched = try_batch(map, &queue.keys, &queue.vals);
        let mut changed = false;
        for ((w, &key), &desired) in queue.pending.iter().zip(&queue.keys).zip(&queue.vals) {
            let color = cfg.l2_services[usize::from(w.idx)].color;
            let st = &mut self.services[usize::from(w.idx)];
            let prev_vis = st.visible();
            if write_verified(map, batched, &key, &desired) {
                if let Some((old_key, _)) = st.committed {
                    if old_key != key {
                        queue.replaced.push(old_key);
                    }
                }
                st.committed = Some((key, desired));
                st.state = w.state;
                st.reason = w.reason;
                st.n_segs = w.n_segs;
                st.hdr_len = w.hdr_len;
                st.max_frame = w.max_frame;
                self.installs_ok = self.installs_ok.saturating_add(1);
            } else {
                // Follower 2PC failure:
                // P2-5: When desired IS DROP, fallback MUST also be DROP (never fail open!).
                // Otherwise restore previous committed valid carrier (same key) or fail-closed DROP.
                self.installs_verify_fail = self.installs_verify_fail.saturating_add(1);
                let fallback = match st.committed {
                    Some((prev_key, prev_val))
                        if !w.is_drop
                            && prev_key == key
                            && (prev_val.flags & TE_L2_FLAG_DROP) == 0 =>
                    {
                        prev_val
                    }
                    _ => compile_drop_value(color, sr_oif),
                };
                let reverted = write_verified(map, false, &key, &fallback);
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
            changed |= prev_vis != st.visible();
        }
        queue.written.append(&mut queue.keys);
        queue.vals.clear();
        queue.pending.clear();
        changed
    }

    /// Sorted, distinct parents of the just-committed policies that carry an L2 service.
    fn committed_parents(
        &self,
        policies: &[PolicyRuntime],
        committed_pidxs: &[usize],
    ) -> Vec<(NodeId, u8)> {
        let mut parents: Vec<(NodeId, u8)> = committed_pidxs
            .iter()
            .filter_map(|&i| policies.get(i))
            .filter(|p| p.rule.objective != ObjectiveKind::FlexAlgo)
            .map(|p| (p.rule.endpoint, p.rule.color.0))
            .filter(|p| self.by_parent.contains_key(p))
            .collect();
        parents.sort_unstable();
        parents.dedup();
        parents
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
        nf_frozen: bool,
        mono_s: u64,
        map: Option<&mut dyn L2PwMapOps>,
    ) {
        if !self.authorized || committed_pidxs.is_empty() {
            return;
        }
        let Some(map) = map else {
            return;
        };
        let parents = self.committed_parents(policies, committed_pidxs);
        if parents.is_empty() {
            return;
        }
        let empty_flex: [FlexAlgoStatusSnapshot; 0] = [];
        let empty_mtus: BTreeMap<u8, u16> = BTreeMap::new();
        let empty_ok_algos: BTreeSet<u8> = BTreeSet::new();
        let ctx = L2SyncCtx {
            cfg,
            policies,
            flex_snaps: &empty_flex,
            flex_min_mtu_by_algo: &empty_mtus,
            flex_ok_algos: &empty_ok_algos,
            mc_enabled_now,
            nf_frozen,
            mono_s,
            filter_parents: Some(&parents),
            force_audit: false,
        };
        self.sync_services(
            &ctx,
            |eg| identity_rt.node_supports_caps16(eg, base_caps, CAP16_END_DX2),
            |n| identity_rt.node_supports_caps16(n, base_caps, CAP16_MULTI_CONTAINER),
            |_, _| false,
            |name| programmer.ifindex(name).ok(),
            |_| None,
            Some(map),
        );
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

    /// Returns a cached compact `Arc<[L2ServiceCompactStatus]>` rebuilt ONLY when `status_gen`
    /// changed (zero per-tick allocations; total L2 control-plane heap stays < 512 KiB at 1,792 PWs, `P2-2`).
    pub(crate) fn compact_statuses(&mut self) -> Arc<[L2ServiceCompactStatus]> {
        if self.cached_statuses_gen == self.status_gen
            && self.cached_statuses.len() == self.services.len()
        {
            return Arc::clone(&self.cached_statuses);
        }
        let rebuilt: Arc<[L2ServiceCompactStatus]> = self
            .services
            .iter()
            .map(|st| {
                let mut segs = [Ipv6Addr::UNSPECIFIED; 2];
                let mut n_segs = 0u8;
                if let Some((_, v)) = st.committed {
                    if (v.flags & TE_L2_FLAG_DROP) == 0 {
                        let n = (v.n_segs as usize).min(2);
                        n_segs = n as u8;
                        for (i, dst) in segs.iter_mut().enumerate().take(n) {
                            *dst = Ipv6Addr::from(v.segs[i]);
                        }
                    }
                }
                L2ServiceCompactStatus {
                    state: st.state.as_str(),
                    reason: st.reason,
                    n_segs,
                    hdr_len: st.hdr_len,
                    max_frame: st.max_frame,
                    segs,
                }
            })
            .collect::<Vec<_>>()
            .into();
        self.cached_statuses = Arc::clone(&rebuilt);
        self.cached_statuses_gen = self.status_gen;
        rebuilt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_sync::{compile_policy_route, compute_orphan_plan, BootDataplaneSnapshot};
    use crate::planner::{build_l2_static_meta, L2ServiceStaticMeta};
    use veer_common::{parse_ipv4_cidr, AbstractPath, TransportId};
    use veer_cspf::{AntiFlapConfig, AntiFlapState};
    use veer_dataplane::{create_backend, BackendContext, ObservedV6Route, RouteKey};
    use veer_ebpf::l2_abi::{TE_L2_FLAG_FLEX_CARRIER, TE_L2_FLAG_VLAN_STRIP};

    #[derive(Default)]
    struct MockL2Map {
        entries: BTreeMap<TeL2PwKeyV1, TeL2PwV1>,
        corrupt_next_lookup: bool,
        fail_next_update: bool,
        update_calls: usize,
        batch_calls: usize,
        /// Remaining per-element update failures by key.
        fail_updates: BTreeMap<TeL2PwKeyV1, usize>,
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
            self.update_calls += 1;
            if let Some(left) = self.fail_updates.get_mut(key).filter(|left| **left > 0) {
                *left -= 1;
                return Err("injected per-key failure".to_string());
            }
            if self.fail_next_update {
                self.fail_next_update = false;
                return Err("injected ENOSPC".to_string());
            }
            self.entries.insert(*key, *val);
            Ok(())
        }

        fn update_batch(&mut self, keys: &[TeL2PwKeyV1], vals: &[TeL2PwV1]) -> Result<(), String> {
            assert_eq!(keys.len(), vals.len());
            self.batch_calls += 1;
            // A pending one-shot failure rejects the batch and hits the first per-element retry.
            if self.fail_next_update {
                return Err("injected batch failure".to_string());
            }
            // Stops at the first key with a pending failure, leaving it to the retry.
            for (k, v) in keys.iter().zip(vals) {
                if self.fail_updates.get(k).is_some_and(|left| *left > 0) {
                    return Err("injected partial batch".to_string());
                }
                self.entries.insert(*k, *v);
            }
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
            route_rewrite_due: false,
            mtu_infeasible: false,
            route_mtu_below_v6_min: false,
            sbfd: None,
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
            repairs_unencodable: 0,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: false,
            plr_failed_neighbors: Vec::new(),
        }]
    }

    fn ok_flex_128() -> BTreeSet<u8> {
        let mut s = BTreeSet::new();
        s.insert(128);
        s
    }

    fn std_resolve(n: &str) -> Option<u32> {
        match n {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        }
    }

    #[test]
    fn l2_pw_value_matches_policy_carriers() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let mut flex_mtus = BTreeMap::new();
        flex_mtus.insert(128u8, 1400u16);
        let ok_flex = ok_flex_128();
        let flex_snaps = mk_flex_snap(true);

        // 1. Single-container path [1, 2, 7] (2 hops -> c=1, hdr_len=54, max_frame=1420-40=1380)
        let pols_c1 = vec![mk_policy_rt(&cfg, &[1, 2, 7], 1420, true)];
        let ctx1 = L2SyncCtx {
            cfg: &cfg,
            policies: &pols_c1,
            flex_snaps: &flex_snaps,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: true,
            nf_frozen: false,
            mono_s: 100,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx1,
            |_| true,
            |_| true,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        let v_a = map.entries[&TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        }];
        assert_eq!(v_a.abi_version, TE_L2_ABI_VERSION);
        assert_eq!(v_a.n_segs, 1);
        assert_eq!(v_a.hdr_len, 54);
        assert_eq!(v_a.max_frame, 1380);
        assert_eq!(v_a.oif_ifindex, 5);
        assert_eq!(
            Ipv6Addr::from(v_a.src6),
            "fd7e:7e00:1::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            Ipv6Addr::from(v_a.segs[0]),
            "fd7e:7e00:2:7:f801::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(v_a.flags, TE_L2_FLAG_COUNTERS);

        let v_vlan = map.entries[&TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 100,
            pad: 0,
        }];
        assert_eq!(v_vlan.flags, TE_L2_FLAG_COUNTERS | TE_L2_FLAG_VLAN_STRIP);
        assert_eq!(
            Ipv6Addr::from(v_vlan.segs[0]),
            "fd7e:7e00:2:7:f802::".parse::<Ipv6Addr>().unwrap()
        );

        let v_flex = map.entries[&TeL2PwKeyV1 {
            ifindex: 11,
            vlan: 0,
            pad: 0,
        }];
        assert_eq!(v_flex.flags, TE_L2_FLAG_COUNTERS | TE_L2_FLAG_FLEX_CARRIER);
        assert_eq!(v_flex.n_segs, 1);
        assert_eq!(v_flex.hdr_len, 54);
        assert_eq!(v_flex.max_frame, 1360);
        assert_eq!(
            Ipv6Addr::from(v_flex.src6),
            "fd7e:7e80:1::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            Ipv6Addr::from(v_flex.segs[0]),
            "fd7e:7e80:7:f803::".parse::<Ipv6Addr>().unwrap()
        );

        // 2. Two-container 6-hop path [1, 2, 3, 4, 5, 6, 7] (c=2, hdr_len=78, max_frame=1420-64=1356)
        // Gate W4 P2-7: Even with mc_enabled_now=false (unrelated neighbor expired), path-level MC
        // capability on hops [1..7] keeps the c=2 PW forwarding alongside its committed L3 parent!
        let pols_c2 = vec![mk_policy_rt(&cfg, &[1, 2, 3, 4, 5, 6, 7], 1420, true)];
        let ctx2 = L2SyncCtx {
            cfg: &cfg,
            policies: &pols_c2,
            flex_snaps: &flex_snaps,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 101,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx2,
            |_| true,
            |_| true,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        let v_c2 = map.entries[&TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        }];
        assert_eq!(v_c2.n_segs, 2);
        assert_eq!(v_c2.hdr_len, 78);
        assert_eq!(v_c2.max_frame, 1356);
        assert_eq!(
            Ipv6Addr::from(v_c2.segs[0]),
            "fd7e:7e00:2:3:4:5:6::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            Ipv6Addr::from(v_c2.segs[1]),
            "fd7e:7e00:7:f801::".parse::<Ipv6Addr>().unwrap()
        );
    }

    /// Full (unfiltered) sync of `mk_l2_cfg` with a committed parent; returns `eline-a` state/reason.
    fn tcx_sync(
        rt: &mut L2Runtime,
        map: &mut MockL2Map,
        egress_ok: bool,
        force_audit: bool,
        tcx: Option<bool>,
    ) -> (String, String) {
        let cfg = mk_l2_cfg();
        let committed = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let flex_snaps = mk_flex_snap(false);
        let flex_mtus = BTreeMap::new();
        let ok_algos = BTreeSet::new();
        let ctx = L2SyncCtx {
            cfg: &cfg,
            policies: &committed,
            flex_snaps: &flex_snaps,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_algos,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 100,
            filter_parents: None,
            force_audit,
        };
        rt.sync_services(
            &ctx,
            |_| egress_ok,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| tcx,
            Some(map),
        );
        let s = rt.compact_statuses();
        (s[0].state.to_string(), s[0].reason.to_string())
    }

    fn st(state: &str, reason: &str) -> (String, String) {
        (state.to_string(), reason.to_string())
    }

    #[test]
    fn l2_tcx_unknown_keeps_previous_verdict() {
        let mut rt = L2Runtime::new(&mk_l2_cfg(), ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let detached = st("degraded", "tcx_detached");
        let up = st("up", "active");
        assert_eq!(
            tcx_sync(&mut rt, &mut map, true, true, None),
            up,
            "never queried"
        );
        assert_eq!(
            tcx_sync(&mut rt, &mut map, true, true, Some(false)),
            detached
        );
        assert_eq!(tcx_sync(&mut rt, &mut map, true, true, None), detached);
        assert_eq!(tcx_sync(&mut rt, &mut map, true, true, Some(true)), up);
        assert_eq!(tcx_sync(&mut rt, &mut map, true, true, None), up);
    }

    #[test]
    fn l2_tcx_detached_survives_down_transition() {
        let mut rt = L2Runtime::new(&mk_l2_cfg(), ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let detached = st("degraded", "tcx_detached");
        assert_eq!(
            tcx_sync(&mut rt, &mut map, true, true, Some(false)),
            detached
        );
        assert_eq!(
            tcx_sync(&mut rt, &mut map, false, false, None),
            st("down", "egress_no_end_dx2")
        );
        assert_eq!(tcx_sync(&mut rt, &mut map, true, false, None), detached);
    }

    #[test]
    fn l2_tcx_collect_maps_presence_and_omits_errors() {
        let got = collect_tcx_attached(&BTreeSet::from([10, 11, 12]), |i| match i {
            10 => Ok(vec![7]),
            11 => Ok(Vec::new()),
            _ => Err("ENODEV".to_string()),
        });
        assert_eq!(got, BTreeMap::from([(10, true), (11, false)]));
    }

    #[test]
    fn l2_tcx_ac_ifindices_dedups_and_omits_unresolved() {
        // eline-a and eline-vlan share ac0.
        let cfg = mk_l2_cfg();
        assert_eq!(ac_ifindices(&cfg, std_resolve), BTreeSet::from([10, 11]));
        let only_ac0 = ac_ifindices(&cfg, |n| if n == "ac1" { None } else { std_resolve(n) });
        assert_eq!(only_ac0, BTreeSet::from([10]));
    }

    #[test]
    fn l2_tcx_query_failure_is_unknown_and_latched() {
        let mut rt = L2Runtime::new(&mk_l2_cfg(), ExecutionMode::Apply, true);
        assert!(rt.record_tcx_query(Err("setns".to_string())).is_empty());
        assert!(rt.tcx_query_failing);
        assert_eq!(
            rt.record_tcx_query(Ok(BTreeMap::from([(10, false)]))).len(),
            1
        );
        assert!(!rt.tcx_query_failing);
    }

    #[test]
    fn l2_follower_commits_only_after_parent() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let empty_ok = BTreeSet::new();
        let ok_flex = ok_flex_128();
        let flex_down = mk_flex_snap(false);
        let flex_up = mk_flex_snap(true);

        // Parent policy is NOT in_sync yet (parent 2PC uncommitted) -> follower MUST install DROP!
        let uncommitted = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
        let ctx0 = L2SyncCtx {
            cfg: &cfg,
            policies: &uncommitted,
            flex_snaps: &flex_down,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &empty_ok,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 10,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx0,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        let k0 = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        };
        assert_ne!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        assert_eq!(rt.metrics().state_up, 0);
        assert_eq!(rt.metrics().state_down, 3);

        // Once parent commits (in_sync = true), follower installs forwarding carrier.
        let committed = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let ctx1 = L2SyncCtx {
            cfg: &cfg,
            policies: &committed,
            flex_snaps: &flex_down,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &empty_ok,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 11,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx1,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        assert_eq!(
            Ipv6Addr::from(map.entries[&k0].segs[0]),
            "fd7e:7e00:7:f801::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(rt.metrics().state_up, 2);
        assert_eq!(rt.metrics().state_down, 1);

        // If egress drops CAP16_END_DX2 bit 6 -> state becomes down with egress_no_end_dx2 and DROP installed!
        let ctx2 = L2SyncCtx {
            cfg: &cfg,
            policies: &committed,
            flex_snaps: &flex_up,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 12,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx2,
            |_| false,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_ne!(map.entries[&k0].flags & TE_L2_FLAG_DROP, 0);
        let snaps = rt.compact_statuses();
        assert_eq!(snaps[0].state, "down");
        assert_eq!(snaps[0].reason, "egress_no_end_dx2");
    }

    /// A transport coming back asks for the parent's route to be written again. The parent is
    /// still in sync meanwhile, so its followers keep their carrier.
    #[test]
    fn l2_follower_keeps_its_carrier_while_a_relinked_parent_is_rewritten() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let flex_ok = BTreeSet::new();
        let flex_snaps = mk_flex_snap(false);
        let mut policies = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let key = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        };
        let mut sync = |policies: &[PolicyRuntime], mono_s| {
            let ctx = L2SyncCtx {
                cfg: &cfg,
                policies,
                flex_snaps: &flex_snaps,
                flex_min_mtu_by_algo: &flex_mtus,
                flex_ok_algos: &flex_ok,
                mc_enabled_now: false,
                nf_frozen: false,
                mono_s,
                filter_parents: None,
                force_audit: true,
            };
            rt.sync_services(
                &ctx,
                |_| true,
                |_| false,
                |_, _| false,
                std_resolve,
                |_| Some(true),
                Some(&mut map),
            );
            map.entries[&key]
        };
        let before = sync(&policies, 10);
        assert_eq!(before.flags & TE_L2_FLAG_DROP, 0);

        let down = BTreeSet::from([(NodeId::new(7).unwrap(), TransportId::PRIMARY)]);
        crate::runtime::mark_relinked_policies(&mut policies, &down, &BTreeSet::new());
        assert!(policies[0].route_rewrite_due && policies[0].in_sync);
        assert_eq!(sync(&policies, 11), before);
    }

    #[test]
    fn l2_follower_reverts_on_readback_mismatch() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let empty_ok = BTreeSet::new();
        let flex_down = mk_flex_snap(false);

        // Initial clean commit on path [1, 7].
        let p1 = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let ctx1 = L2SyncCtx {
            cfg: &cfg,
            policies: &p1,
            flex_snaps: &flex_down,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &empty_ok,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 10,
            filter_parents: Some(&[(NodeId::new(7).unwrap(), 10)]),
            force_audit: false,
        };
        rt.sync_services(
            &ctx1,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        let k0 = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        };
        let prev_val = map.entries[&k0];
        assert_eq!(rt.metrics().installs_ok, 2);

        // Update failure on forwarding change -> restores prev_val cleanly.
        let p2 = vec![mk_policy_rt(&cfg, &[1, 2, 7], 1420, true)];
        let ctx2 = L2SyncCtx {
            cfg: &cfg,
            policies: &p2,
            flex_snaps: &flex_down,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &empty_ok,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 11,
            filter_parents: Some(&[(NodeId::new(7).unwrap(), 10)]),
            force_audit: false,
        };
        map.fail_next_update = true;
        rt.sync_services(
            &ctx2,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(
            map.entries[&k0], prev_val,
            "previous valid carrier must be restored"
        );
        let m = rt.metrics();
        assert_eq!(m.installs_verify_fail, 1);
        assert_eq!(m.installs_reverted, 1);
        assert_eq!(rt.compact_statuses()[0].state, "degraded");
        assert_eq!(rt.compact_statuses()[0].reason, "verify_fail_reverted");

        // Gate W4 P2-5: When desired IS DROP and first update fails, fallback MUST install DROP (never fail open!).
        map.fail_next_update = true;
        rt.sync_services(
            &ctx2,
            |_| false,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_ne!(
            map.entries[&k0].flags & TE_L2_FLAG_DROP,
            0,
            "DROP verify failure must never fail open to previous carrier"
        );

        // Readback mismatch -> fails verify & marks degraded.
        map.corrupt_next_lookup = true;
        rt.sync_services(
            &ctx2,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert!(rt.metrics().installs_verify_fail >= 3);
        assert_eq!(rt.compact_statuses()[0].state, "degraded");
    }

    #[test]
    fn gate_w4_restart_hold_stale_prune_reload_audit_and_vlan_only_drop() {
        // Test P1-1 (hitless restart hold), P1-2 (stale key prune), P1-3 (map reload),
        // P2-1 (verify-first audit zero writes), P2-6 (AC bounce state restore),
        // P2-8 (nf_frozen), P2-9 (Flex route verification), P2-16 (VLAN-only (ac, 0) DROP).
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
name = "eline-vlan-only"
egress = 7
color = 10
ac_iface = "ac0"
vlan = 100
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801

[[l2_services]]
name = "eline-flex"
egress = 7
color = 128
ac_iface = "ac1"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF802
remote_dx2_func = 0xF802
"#;
        let cfg = AgentConfig::from_toml_str(raw).unwrap();
        let mut map = MockL2Map::default();
        let k_v100 = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 100,
            pad: 0,
        };
        let k_stale = TeL2PwKeyV1 {
            ifindex: 99,
            vlan: 42,
            pad: 0,
        };
        let existing_fwd = TeL2PwV1 {
            abi_version: TE_L2_ABI_VERSION,
            flags: TE_L2_FLAG_COUNTERS,
            n_segs: 1,
            color: 10,
            hdr_len: 54,
            max_frame: 1380,
            oif_ifindex: 5,
            src6: "fd7e:7e00:1::1".parse::<Ipv6Addr>().unwrap().octets(),
            segs: [
                "fd7e:7e00:7:f801::".parse::<Ipv6Addr>().unwrap().octets(),
                [0; 16],
                [0; 16],
            ],
        };
        map.entries.insert(k_v100, existing_fwd);
        map.entries.insert(k_stale, existing_fwd);

        // P1-1 + P1-2: Startup seed preserves k_v100 under restart_hold and deletes k_stale.
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        assert_eq!(rt.seed_from_pinned_map(&cfg, std_resolve, &mut map, 100), 1);
        assert!(
            !map.entries.contains_key(&k_stale),
            "stale key must be pruned at startup"
        );

        let uncommitted = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
        let flex_up = mk_flex_snap(true);
        let mut flex_mtus = BTreeMap::new();
        flex_mtus.insert(128, 1400);
        let empty_ok = BTreeSet::new();
        let ok_flex = ok_flex_128();

        // Within restart hold window (t=105 < 115): k_v100 MUST stay forwarding, NOT overwritten with DROP!
        let ctx_hold = L2SyncCtx {
            cfg: &cfg,
            policies: &uncommitted,
            flex_snaps: &flex_up,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &empty_ok,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 105,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx_hold,
            |_| false,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(
            map.entries[&k_v100], existing_fwd,
            "restart_hold must preserve live forwarding entry"
        );
        assert_eq!(rt.compact_statuses()[0].reason, "restart_hold");
        // P2-16: VLAN-only AC ac0 (ifindex 10) must have fail-closed DROP sentinel at (10, 0).
        let k_ac0_untagged = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        };
        assert_ne!(map.entries[&k_ac0_untagged].flags & TE_L2_FLAG_DROP, 0);

        // P2-9: Even with egress CAP16_END_DX2=true, Flex PW must stay down when flex_ok_algos
        // lacks 128 or flex_has_route is false!
        rt.sync_services(
            &ctx_hold,
            |_| true,
            |_| false,
            |_, _| false,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(rt.compact_statuses()[1].reason, "flex_route_unverified");

        // Parent converges + Flex verifies -> both UP; P2-1 steady force_audit does ZERO updates!
        let committed = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let ctx_up = L2SyncCtx {
            cfg: &cfg,
            policies: &committed,
            flex_snaps: &flex_up,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 106,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx_up,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(rt.metrics().state_up, 2);
        let calls_before_audit = map.update_calls;
        let ok_before_audit = rt.metrics().installs_ok;
        let ctx_audit = L2SyncCtx {
            force_audit: true,
            mono_s: 116,
            ..ctx_up
        };
        rt.sync_services(
            &ctx_audit,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(
            map.update_calls, calls_before_audit,
            "verify-first audit must do 0 BPF writes when clean"
        );
        assert_eq!(
            rt.metrics().installs_ok,
            ok_before_audit,
            "steady audit must not inflate installs_ok"
        );

        // P2-3: Detached TCX on ac0 during audit marks service degraded/tcx_detached.
        rt.sync_services(
            &ctx_audit,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |ifidx| Some(ifidx != 10),
            Some(&mut map),
        );
        assert_eq!(rt.compact_statuses()[0].state, "degraded");
        assert_eq!(rt.compact_statuses()[0].reason, "tcx_detached");
        assert_eq!(rt.compact_statuses()[1].state, "up");

        // P2-6: Brief AC disappearance + return with same ifindex restores Up and max_frame immediately.
        let ctx_miss = L2SyncCtx {
            force_audit: false,
            mono_s: 117,
            ..ctx_up
        };
        rt.sync_services(
            &ctx_miss,
            |_| true,
            |_| false,
            |_, _| true,
            |n| if n == "ac0" { None } else { std_resolve(n) },
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(rt.compact_statuses()[0].state, "down");
        assert_eq!(rt.compact_statuses()[0].max_frame, 0);
        rt.sync_services(
            &ctx_miss,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(rt.compact_statuses()[0].state, "up");
        assert_eq!(rt.compact_statuses()[0].max_frame, 1380);

        // P1-3: Reloading the map clears committed and repopulates the empty map on the very next sync!
        map.entries.clear();
        rt.on_map_reloaded();
        rt.sync_services(
            &ctx_miss,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert!(map.entries.contains_key(&k_v100));
        assert!(map.entries.contains_key(&k_ac0_untagged));

        // P2-8: nf_frozen blocks forwarding updates (path change), while still allowing DROP!
        let p_new = vec![mk_policy_rt(&cfg, &[1, 2, 7], 1420, true)];
        let ctx_frozen = L2SyncCtx {
            cfg: &cfg,
            policies: &p_new,
            flex_snaps: &flex_up,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: true,
            mono_s: 120,
            filter_parents: None,
            force_audit: false,
        };
        let before_frozen = map.entries[&k_v100];
        rt.sync_services(
            &ctx_frozen,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(
            map.entries[&k_v100], before_frozen,
            "nf_frozen must block forwarding change"
        );
        assert_eq!(rt.compact_statuses()[0].reason, "nf_frozen");
        rt.sync_services(
            &ctx_frozen,
            |_| false,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_ne!(
            map.entries[&k_v100].flags & TE_L2_FLAG_DROP,
            0,
            "nf_frozen must still allow fail-closed DROP"
        );
    }

    #[test]
    fn flex_restart_hold_lasts_one_edge_attr_refresh_and_never_reads_up() {
        let cfg = mk_l2_cfg();
        let flex = cfg.l2_services.iter().position(|s| s.color >= 128).unwrap();
        let plain = cfg.l2_services.iter().position(|s| s.color < 128).unwrap();
        let mut map = MockL2Map::default();
        let seeded: Vec<(usize, TeL2PwKeyV1, TeL2PwV1)> = [flex, plain]
            .map(|i| {
                let svc = &cfg.l2_services[i];
                let key = TeL2PwKeyV1 {
                    ifindex: std_resolve(&svc.ac_iface).unwrap(),
                    vlan: svc.vlan,
                    pad: 0,
                };
                let block = if svc.color >= 128 {
                    "fd7e:7e80"
                } else {
                    "fd7e:7e00"
                };
                let sid = format!("{block}:7:{:x}::", svc.remote_dx2_func);
                let val = TeL2PwV1 {
                    abi_version: TE_L2_ABI_VERSION,
                    flags: TE_L2_FLAG_COUNTERS,
                    n_segs: 1,
                    color: svc.color,
                    hdr_len: 54,
                    max_frame: 1380,
                    oif_ifindex: 5,
                    src6: [1; 16],
                    segs: [sid.parse::<Ipv6Addr>().unwrap().octets(), [0; 16], [0; 16]],
                };
                map.entries.insert(key, val);
                (i, key, val)
            })
            .into();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        assert_eq!(rt.seed_from_pinned_map(&cfg, std_resolve, &mut map, 100), 2);

        let uncommitted = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
        let flex_snaps = mk_flex_snap(false);
        let flex_mtus = BTreeMap::new();
        let ok_algos = ok_flex_128();
        let mut sync_at = |mono_s: u64, map: &mut MockL2Map| {
            let ctx = L2SyncCtx {
                cfg: &cfg,
                policies: &uncommitted,
                flex_snaps: &flex_snaps,
                flex_min_mtu_by_algo: &flex_mtus,
                flex_ok_algos: &ok_algos,
                mc_enabled_now: false,
                nf_frozen: false,
                mono_s,
                filter_parents: None,
                force_audit: false,
            };
            rt.sync_services(
                &ctx,
                |_| true,
                |_| false,
                |_, _| false,
                std_resolve,
                |_| Some(true),
                Some(map),
            );
            let s = rt.compact_statuses();
            [flex, plain].map(|i| (s[i].state.to_string(), s[i].reason.to_string()))
        };
        let (_, flex_key, flex_val) = seeded[0];
        let (_, plain_key, plain_val) = seeded[1];

        assert_eq!(
            sync_at(114, &mut map),
            [
                st("degraded", "restart_hold"),
                st("degraded", "restart_hold")
            ]
        );
        // A color below 128 keeps the 15 s hold.
        let held = sync_at(115, &mut map);
        assert_eq!(held[0], st("degraded", "restart_hold"));
        assert_eq!(held[1].0, "down");
        assert_ne!(map.entries[&plain_key], plain_val);
        assert_eq!(sync_at(134, &mut map)[0], st("degraded", "restart_hold"));
        assert_eq!(
            map.entries[&flex_key], flex_val,
            "Flex carrier held for one EdgeAttr refresh"
        );
        assert_eq!(
            sync_at(135, &mut map)[0],
            st("down", "flex_route_unverified")
        );
        assert_ne!(map.entries[&flex_key].flags & TE_L2_FLAG_DROP, 0);
    }

    #[test]
    fn flex_route_unverified_is_logged_once_per_transition() {
        let cfg = mk_l2_cfg();
        let flex = cfg.l2_services.iter().position(|s| s.color >= 128).unwrap();
        let svc = &cfg.l2_services[flex];
        let key = TeL2PwKeyV1 {
            ifindex: std_resolve(&svc.ac_iface).unwrap(),
            vlan: svc.vlan,
            pad: 0,
        };
        let val = TeL2PwV1 {
            abi_version: TE_L2_ABI_VERSION,
            flags: TE_L2_FLAG_COUNTERS,
            n_segs: 1,
            color: svc.color,
            hdr_len: 54,
            max_frame: 1380,
            oif_ifindex: 5,
            src6: [1; 16],
            segs: [
                format!("fd7e:7e80:7:{:x}::", svc.remote_dx2_func)
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets(),
                [0; 16],
                [0; 16],
            ],
        };
        let mut map = MockL2Map::default();
        map.entries.insert(key, val);
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        assert_eq!(rt.seed_from_pinned_map(&cfg, std_resolve, &mut map, 100), 1);

        let uncommitted = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
        let flex_snaps = mk_flex_snap(true);
        let flex_mtus = BTreeMap::from([(128u8, 1400u16)]);
        let ok_algos = ok_flex_128();
        let sync =
            |rt: &mut L2Runtime, map: &mut MockL2Map, mono_s: u64, route: bool, tcx: bool| {
                let ctx = L2SyncCtx {
                    cfg: &cfg,
                    policies: &uncommitted,
                    flex_snaps: &flex_snaps,
                    flex_min_mtu_by_algo: &flex_mtus,
                    flex_ok_algos: &ok_algos,
                    mc_enabled_now: false,
                    nf_frozen: false,
                    mono_s,
                    filter_parents: None,
                    force_audit: true,
                };
                rt.sync_services(
                    &ctx,
                    |_| true,
                    |_| false,
                    |_, _| route,
                    std_resolve,
                    |_| Some(tcx),
                    Some(map),
                );
                let s = &rt.compact_statuses()[flex];
                (s.state.to_string(), s.reason.to_string())
            };

        // Held: the old carrier keeps forwarding, under either reason, and nothing is logged.
        for t in 101..120 {
            assert_eq!(
                sync(&mut rt, &mut map, t, false, true),
                st("degraded", "restart_hold")
            );
        }
        for t in 120..135 {
            assert_eq!(
                sync(&mut rt, &mut map, t, false, false),
                st("degraded", "tcx_detached")
            );
        }
        assert_eq!(rt.flex_warnings, 0, "a held pseudowire is not yet affected");

        // Hold over, and the DROP write keeps failing, which also rewrites `reason`.
        map.fail_updates.insert(key, usize::MAX);
        for t in 135..140 {
            assert_eq!(
                sync(&mut rt, &mut map, t, false, true),
                st("degraded", "verify_fail")
            );
        }
        assert_eq!(rt.flex_warnings, 1);
        map.fail_updates.clear();
        for t in 140..145 {
            assert_eq!(
                sync(&mut rt, &mut map, t, false, true),
                st("down", "flex_route_unverified")
            );
        }
        assert_eq!(rt.flex_warnings, 1);

        // Verified again, then lost again: a new transition.
        assert_eq!(sync(&mut rt, &mut map, 145, true, true), st("up", "active"));
        for t in 146..149 {
            assert_eq!(
                sync(&mut rt, &mut map, t, false, true),
                st("down", "flex_route_unverified")
            );
        }
        assert_eq!(rt.flex_warnings, 2);
    }

    #[test]
    fn restart_never_holds_a_carrier_the_service_no_longer_names() {
        let cfg = mk_l2_cfg();
        let sid = |a: &str| a.parse::<Ipv6Addr>().unwrap().octets();
        let val = |color: u8, seg: &str| TeL2PwV1 {
            abi_version: TE_L2_ABI_VERSION,
            flags: TE_L2_FLAG_COUNTERS,
            n_segs: 1,
            color,
            hdr_len: 54,
            max_frame: 1380,
            oif_ifindex: 5,
            src6: [1; 16],
            segs: [sid(seg), [0; 16], [0; 16]],
        };
        let flex = TeL2PwKeyV1 {
            ifindex: 11,
            vlan: 0,
            pad: 0,
        };
        let port = TeL2PwKeyV1 {
            ifindex: 10,
            vlan: 0,
            pad: 0,
        };
        // Pinned before the config moved: `eline-flex` (egress 7, F803) and `eline-a`
        // (color 10, egress 7, F801).
        for (key, stale) in [
            (flex, val(128, "fd7e:7e80:6:f803::")),
            (flex, val(128, "fd7e:7e80:7:f809::")),
            (flex, val(129, "fd7e:7e80:7:f803::")),
            (port, val(10, "fd7e:7e00:6:f801::")),
            (port, val(10, "fd7e:7e00:2:7:f809::")),
            (port, val(20, "fd7e:7e00:7:f801::")),
        ] {
            let mut map = MockL2Map::default();
            map.entries.insert(key, stale);
            let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
            assert_eq!(
                rt.seed_from_pinned_map(&cfg, std_resolve, &mut map, 100),
                0,
                "{stale:?}"
            );
            let policies = vec![mk_policy_rt(&cfg, &[1, 7], 1420, false)];
            let ctx = L2SyncCtx {
                cfg: &cfg,
                policies: &policies,
                flex_snaps: &mk_flex_snap(false),
                flex_min_mtu_by_algo: &BTreeMap::new(),
                flex_ok_algos: &ok_flex_128(),
                mc_enabled_now: false,
                nf_frozen: false,
                mono_s: 100,
                filter_parents: None,
                force_audit: false,
            };
            rt.sync_services(
                &ctx,
                |_| true,
                |_| false,
                |_, _| false,
                std_resolve,
                |_| Some(true),
                Some(&mut map),
            );
            assert_ne!(map.entries[&key].flags & TE_L2_FLAG_DROP, 0, "{stale:?}");
        }
        // The same egress and function behind a longer uSID path, or in a second container, is held.
        for held in [
            val(10, "fd7e:7e00:2:3:7:f801::"),
            TeL2PwV1 {
                n_segs: 2,
                segs: [
                    sid("fd7e:7e00:2:3:4:5:6:0"),
                    sid("fd7e:7e00:7:f801::"),
                    [0; 16],
                ],
                ..val(10, "::")
            },
        ] {
            let mut map = MockL2Map::default();
            map.entries.insert(port, held);
            let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
            assert_eq!(
                rt.seed_from_pinned_map(&cfg, std_resolve, &mut map, 100),
                1,
                "{held:?}"
            );
        }
    }

    #[test]
    fn gate_w4_p1_4_dx2_per_ac_isolation_and_debounce() {
        let cfg = mk_l2_cfg();
        // ac1 missing does NOT abort ac0 DX2 routes!
        let (routes, missing) = build_local_dx2_routes_partial(&cfg, |name| match name {
            "ac0" => Ok(10),
            other => Err(format!("missing {other}")),
        })
        .unwrap();
        assert_eq!(routes.len(), 2); // eline-a + eline-vlan on ac0
        assert!(missing.contains("ac1"));

        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let ok = Dx2SyncOutcome {
            verified_routes: 2,
            installed_routes: 2,
            failed_routes: 0,
            missing_acs: missing,
        };
        assert!(
            rt.record_dx2_sync_outcome(&ok),
            "present ACs verified -> CAP16_END_DX2 ready"
        );

        let glitch = Dx2SyncOutcome {
            verified_routes: 1,
            installed_routes: 0,
            failed_routes: 1,
            missing_acs: BTreeSet::new(),
        };
        // Debounce: 1 or 2 transient failures keep CAP16_END_DX2 up; 3rd clears it.
        assert!(rt.record_dx2_sync_outcome(&glitch));
        assert!(rt.record_dx2_sync_outcome(&glitch));
        assert!(!rt.record_dx2_sync_outcome(&glitch));
    }

    #[test]
    fn gate_w4_p2_2_l2_1792_pw_total_heap_under_512kib() {
        let n = 1_792usize;
        let rt_bytes = n * std::mem::size_of::<L2ServiceRuntimeState>();
        let compact_bytes = n * std::mem::size_of::<L2ServiceCompactStatus>();
        // Typical static meta: struct + ~16 B service name + ~8 B AC iface name.
        let static_bytes = n * (std::mem::size_of::<L2ServiceStaticMeta>() + 24);
        let total = rt_bytes + compact_bytes + static_bytes;
        assert!(
            total <= 512 * 1024,
            "1,792 PW total L2 control-plane heap {total} B exceeds 512 KiB budget (rt={rt_bytes}, compact={compact_bytes}, static={static_bytes})"
        );
        // Verify build_l2_static_meta works cleanly and matches expected fields.
        let cfg = mk_l2_cfg();
        let meta = build_l2_static_meta(&cfg);
        assert_eq!(meta.len(), 3);
        assert_eq!(&*meta[0].name, "eline-a");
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

        let (routes, missing) = build_local_dx2_routes_partial(&cfg, |name| match name {
            "ac0" => Ok(10),
            "ac1" => Ok(11),
            other => Err(format!("missing {other}")),
        })
        .unwrap();
        assert!(missing.is_empty());
        assert_eq!(routes.len(), 4);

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
            main_nexthop_details: BTreeMap::new(),
        };
        let orphan = compute_orphan_plan(&snap, &spec);
        assert_eq!(orphan.v6_routes.len(), 1);
        assert_eq!(orphan.v6_routes[0].1, stale_key);
    }

    #[test]
    fn l2_rollback_clears_map_and_routes() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let flex_mtus = BTreeMap::new();
        let ok_flex = ok_flex_128();
        let flex_up = mk_flex_snap(true);
        let pols = vec![mk_policy_rt(&cfg, &[1, 7], 1420, true)];
        let ctx = L2SyncCtx {
            cfg: &cfg,
            policies: &pols,
            flex_snaps: &flex_up,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 10,
            filter_parents: None,
            force_audit: false,
        };
        rt.sync_services(
            &ctx,
            |_| true,
            |_| false,
            |_, _| true,
            std_resolve,
            |_| Some(true),
            Some(&mut map),
        );
        assert_eq!(map.entries.len(), 3);
        let removed = rollback_l2_map_entries(&mut map).unwrap();
        assert_eq!(removed, 3);
        assert!(map.entries.is_empty());

        let (routes, missing) = build_local_dx2_routes_partial(&cfg, |_| Ok(10)).unwrap();
        assert!(missing.is_empty());
        assert!(!routes.is_empty());
        assert!(routes.iter().all(|r| r.proto == cfg.route_proto));
        let mut desired_tables = BTreeSet::new();
        for r in &routes {
            desired_tables.insert(r.table_id);
        }
        assert!(desired_tables.contains(&254));
        assert!(desired_tables.contains(&1601));
    }

    /// Full or parent-filtered sync of `cfg`'s services against a committed parent on `[1, 7]`.
    fn batch_sync(
        rt: &mut L2Runtime,
        map: &mut MockL2Map,
        cfg: &AgentConfig,
        parents: Option<&[(NodeId, u8)]>,
        egress_ok: bool,
        resolve: impl Fn(&str) -> Option<u32>,
    ) {
        let policies = vec![mk_policy_rt(cfg, &[1, 7], 1420, true)];
        let flex_snaps = mk_flex_snap(true);
        let flex_mtus = BTreeMap::from([(128u8, 1400u16)]);
        let ok_flex = ok_flex_128();
        let ctx = L2SyncCtx {
            cfg,
            policies: &policies,
            flex_snaps: &flex_snaps,
            flex_min_mtu_by_algo: &flex_mtus,
            flex_ok_algos: &ok_flex,
            mc_enabled_now: false,
            nf_frozen: false,
            mono_s: 100,
            filter_parents: parents,
            force_audit: false,
        };
        rt.sync_services(
            &ctx,
            |_| egress_ok,
            |_| false,
            |_, _| true,
            resolve,
            |_| None,
            Some(map),
        );
    }

    fn pw_key(ifindex: u32, vlan: u16) -> TeL2PwKeyV1 {
        TeL2PwKeyV1 {
            ifindex,
            vlan,
            pad: 0,
        }
    }

    /// `mk_l2_cfg` with `n` VLAN services `1..=n` on ac0.
    fn many_vlan_cfg(n: u16) -> AgentConfig {
        let mut cfg = mk_l2_cfg();
        let template = cfg.l2_services[1].clone();
        cfg.l2_services = (1..=n)
            .map(|vlan| L2ServiceConfig {
                name: format!("eline-{vlan}"),
                vlan,
                ..template.clone()
            })
            .collect();
        cfg
    }

    #[test]
    fn l2_batch_chunks_many_pws_and_verifies_each() {
        let cfg = many_vlan_cfg(600);
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        // 256 + 256 + 88 service writes; the single VLAN-only sentinel is written directly.
        assert_eq!((map.batch_calls, map.update_calls), (3, 1));
        assert_eq!(map.entries.len(), 601);
        assert_eq!(
            (rt.metrics().installs_ok, rt.metrics().state_up),
            (600, 600)
        );
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        assert_eq!(
            (map.batch_calls, map.update_calls),
            (3, 1),
            "clean sync writes nothing"
        );
    }

    #[test]
    fn l2_batch_partial_failure_falls_back_per_element() {
        let cfg = many_vlan_cfg(4);
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        // Key 3 stops the batch, then rejects both the retry and the fail-closed fallback.
        map.fail_updates.insert(pw_key(10, 3), 2);
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        assert!(!map.entries.contains_key(&pw_key(10, 3)));
        let m = rt.metrics();
        assert_eq!(
            (m.installs_ok, m.installs_verify_fail, m.installs_reverted),
            (3, 1, 0)
        );
        assert_eq!(rt.compact_statuses()[2].reason, "verify_fail");
        assert_eq!(rt.compact_statuses()[3].state, "up");
    }

    #[test]
    fn l2_batch_drop_never_fails_open() {
        let cfg = many_vlan_cfg(3);
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        map.fail_updates.insert(pw_key(10, 2), 1);
        batch_sync(&mut rt, &mut map, &cfg, None, false, std_resolve);
        for vlan in 1..=3 {
            assert_ne!(
                map.entries[&pw_key(10, vlan)].flags & TE_L2_FLAG_DROP,
                0,
                "vlan {vlan}"
            );
        }
        assert_eq!(rt.compact_statuses()[1].reason, "verify_fail_reverted");
    }

    #[test]
    fn l2_parent_filter_syncs_only_matching_services_in_one_batch() {
        let cfg = mk_l2_cfg();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let c10 = (NodeId::new(7).unwrap(), 10);
        let c128 = (NodeId::new(7).unwrap(), 128);
        batch_sync(&mut rt, &mut map, &cfg, Some(&[c128]), true, std_resolve);
        assert_eq!(
            map.entries.keys().copied().collect::<Vec<_>>(),
            [pw_key(11, 0)]
        );
        map.entries.clear();
        batch_sync(
            &mut rt,
            &mut map,
            &cfg,
            Some(&[c10, c10]),
            true,
            std_resolve,
        );
        // No VLAN sentinel or prune on a filtered sync, and a repeated parent is one visit.
        assert_eq!(map.entries.len(), 2);
        assert_eq!((map.batch_calls, rt.metrics().installs_ok), (1, 3));
    }

    #[test]
    fn l2_ifindex_swap_keeps_both_fresh_entries() {
        let mut cfg = mk_l2_cfg();
        cfg.l2_services.truncate(1);
        cfg.l2_services.push(L2ServiceConfig {
            name: "eline-b".to_string(),
            ac_iface: "ac1".to_string(),
            ..cfg.l2_services[0].clone()
        });
        let swapped = |n: &str| match n {
            "ac0" => Some(11),
            "ac1" => Some(10),
            other => std_resolve(other),
        };
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        batch_sync(&mut rt, &mut map, &cfg, None, true, swapped);
        assert_eq!(
            map.entries.keys().copied().collect::<Vec<_>>(),
            [pw_key(10, 0), pw_key(11, 0)]
        );
    }

    #[test]
    fn l2_recreated_ac_drops_its_old_key() {
        let cfg = many_vlan_cfg(2);
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        let c10 = (NodeId::new(7).unwrap(), 10);
        batch_sync(&mut rt, &mut map, &cfg, Some(&[c10]), true, std_resolve);
        let moved = |n: &str| if n == "ac0" { Some(12) } else { std_resolve(n) };
        batch_sync(&mut rt, &mut map, &cfg, Some(&[c10]), true, moved);
        assert_eq!(
            map.entries.keys().copied().collect::<Vec<_>>(),
            [pw_key(12, 1), pw_key(12, 2)]
        );
    }

    #[test]
    fn l2_vlan_sentinels_batch_and_cache_only_verified() {
        let mut cfg = mk_l2_cfg();
        cfg.l2_services = vec![cfg.l2_services[1].clone(), cfg.l2_services[1].clone()];
        cfg.l2_services[1].ac_iface = "ac1".to_string();
        let mut rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        map.fail_updates.insert(pw_key(11, 0), 1);
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        // One batch for the services, one for the sentinels.
        assert_eq!(map.batch_calls, 2);
        assert_eq!(
            rt.vlan_drop_committed.keys().copied().collect::<Vec<_>>(),
            [10]
        );
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        assert_eq!(rt.vlan_drop_committed.len(), 2);
    }

    #[test]
    fn l2_committed_parents_are_distinct_and_carry_a_service() {
        let cfg = mk_l2_cfg();
        let rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        let mut other = mk_policy_rt(&cfg, &[1, 7], 1420, true);
        other.rule.color.0 = 20;
        let parent = mk_policy_rt(&cfg, &[1, 7], 1420, true);
        let policies = vec![parent, other];
        assert_eq!(
            rt.committed_parents(&policies, &[0, 1, 0, 9]),
            [(NodeId::new(7).unwrap(), 10)]
        );
    }

    #[test]
    fn l2_precomputed_src6_matches_l2_tunnel_src6() {
        let cfg = mk_l2_cfg();
        let rt = L2Runtime::new(&cfg, ExecutionMode::Apply, true);
        for svc in &cfg.l2_services {
            let want = l2_tunnel_src6(&cfg, svc).unwrap().octets();
            assert_eq!(rt.src6_by_color[&svc.color], Some(want), "{}", svc.name);
        }
        let mut bad = cfg.clone();
        bad.usid_prefix = "not-a-prefix".to_string();
        // Only the construction-time value is used: the sync itself sees the valid config.
        let mut rt = L2Runtime::new(&bad, ExecutionMode::Apply, true);
        let mut map = MockL2Map::default();
        batch_sync(&mut rt, &mut map, &cfg, None, true, std_resolve);
        assert_eq!(rt.compact_statuses()[0].reason, "invalid_src6");
        assert_eq!(rt.compact_statuses()[2].state, "up");
    }
}
