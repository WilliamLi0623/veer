// SPDX-License-Identifier: MIT OR Apache-2.0
//! Type-isolated `ShadowPlanner` for `ExecutionMode::Simulate`.
//!
//! Holds its own `AntiFlapState` per policy completely separate from live `PolicyRuntime`,
//! compiles desired SRv6 / SR-MPLS routes without issuing any netlink writes, and diffs
//! desired state against read-only kernel dumps (`dump_managed_v4_routes` / `dump_v6_routes`)
//! to expose `missing` / `extra` / `mismatch` / `in_sync` / `planned_switches` via `/v1/plan`.

use crate::compute::{eval_path_excursion_ms, PolicyRuntime};
use crate::dataplane_sync::compile_policy_route;
use crate::flex_runtime::{compute_stale_v6_keys, FlexAlgoStatusSnapshot, FlexDataplanePlan};
use crate::transport_runtime::{
    PeerTransportSelector, TransportCandidateInput, TransportProposal, TransportSelectorConfig,
};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::Arc;
use veer_common::{
    parse_ipv4_cidr, AbstractPath, AgentConfig, ExecutionMode, FlexAlgoDef, L2ServiceConfig,
    NodeId, ObjectiveKind, PolicyRule, TransportId,
};
use veer_cspf::{AntiFlapConfig, AntiFlapState, Proposal, TopologyGraph};
use veer_dataplane::{
    check_observed_v4_route, check_observed_v6_route, create_backend, encode_usid_carriers,
    flex_sid_64, BackendContext, DesiredRoute, ObservedRoute, ObservedV6Route, RouteKey,
    RouteKeyV6,
};
use veer_ebpf::l2_abi::{
    l2_encap_hdr_len, TeL2PwKeyV1, TeL2PwStatsV1, TeL2PwV1, TE_L2_ABI_VERSION, TE_L2_FLAG_COUNTERS,
    TE_L2_FLAG_DROP, TE_L2_FLAG_FLEX_CARRIER, TE_L2_FLAG_VLAN_STRIP,
};
use veer_probe::gauge::GaugeSolution;

#[derive(Debug, Clone, Serialize)]
pub struct PlannedPolicyDiff {
    pub name: String,
    pub endpoint: u16,
    pub color: u8,
    pub table_id: u32,
    pub dst_prefix: String,
    pub backend: String,
    /// One of: `"in_sync"`, `"missing"`, `"mismatch"`, `"unplanned"`, `"observe_only"`.
    pub diff_status: String,
    pub planned_hops: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub planned_cost_ms: Option<f64>,
    pub planned_summary: String,
    pub planned_switches: u64,
    pub last_reason: String,
    pub kernel_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedFlexDiff {
    pub algo: u8,
    pub table_id: u32,
    pub route_proto: u8,
    pub missing: usize,
    pub extra: usize,
    pub mismatch: usize,
    pub in_sync: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedTransportDiff {
    pub peer_id: u16,
    pub peer_name: String,
    pub mode: String,
    pub current_tx_id: u8,
    pub current_iface: String,
    pub planned_tx_id: u8,
    pub planned_iface: String,
    pub planned_switches: u64,
    pub last_reason: String,
    pub diff_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedL2Diff {
    pub service: String,
    pub egress: u16,
    pub color: u8,
    pub old_segs: Vec<String>,
    pub new_segs: Vec<String>,
    pub max_frame: u16,
    /// One of: `"install"`, `"update"`, `"in_sync"`, `"drop_down"`, `"unplanned"`, `"observe_only"`.
    pub action: String,
}

/// Immutable per-service metadata built once at startup and shared via `Arc` (`Gate W4 P2-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2ServiceStaticMeta {
    pub name: Box<str>,
    pub egress: u16,
    pub color: u8,
    pub ac_iface: Box<str>,
    pub vlan: u16,
    pub vlan_strip: bool,
    pub local_dx2_func: u16,
    pub remote_dx2_func: u16,
    pub dx2_sid: Ipv6Addr,
}

/// Zero-allocation compact per-PW runtime status published to `/v1/l2` (`Gate W4 P2-2`).
/// 1,792 PWs * <= 72 B = <= 126 KiB total, keeping total L2 control-plane heap well under 512 KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L2ServiceCompactStatus {
    pub state: &'static str,
    pub reason: &'static str,
    pub n_segs: u8,
    pub hdr_len: u16,
    pub max_frame: u16,
    pub segs: [Ipv6Addr; 2],
}

const _: () = assert!(std::mem::size_of::<L2ServiceCompactStatus>() <= 72);

impl Default for L2ServiceCompactStatus {
    fn default() -> Self {
        Self {
            state: "down",
            reason: "initializing",
            n_segs: 0,
            hdr_len: 0,
            max_frame: 0,
            segs: [Ipv6Addr::UNSPECIFIED; 2],
        }
    }
}

/// Builds immutable per-service static metadata once at startup for zero-churn `/v1/l2` publishing.
pub(crate) fn build_l2_static_meta(cfg: &AgentConfig) -> Arc<[L2ServiceStaticMeta]> {
    cfg.l2_services
        .iter()
        .map(|svc| L2ServiceStaticMeta {
            name: svc.name.clone().into_boxed_str(),
            egress: svc.egress.get(),
            color: svc.color,
            ac_iface: svc.ac_iface.clone().into_boxed_str(),
            vlan: svc.vlan,
            vlan_strip: svc.vlan_strip,
            local_dx2_func: svc.local_dx2_func,
            remote_dx2_func: svc.remote_dx2_func,
            dx2_sid: local_dx2_sid_addr(cfg, svc),
        })
        .collect::<Vec<_>>()
        .into()
}

struct L2ServiceJsonRow<'a> {
    meta: &'a L2ServiceStaticMeta,
    st: &'a L2ServiceCompactStatus,
}

impl Serialize for L2ServiceJsonRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("L2ServiceStatusSnapshot", 15)?;
        s.serialize_field("name", &*self.meta.name)?;
        s.serialize_field("egress", &self.meta.egress)?;
        s.serialize_field("color", &self.meta.color)?;
        s.serialize_field("ac_iface", &*self.meta.ac_iface)?;
        s.serialize_field("vlan", &self.meta.vlan)?;
        s.serialize_field("vlan_strip", &self.meta.vlan_strip)?;
        s.serialize_field(
            "local_dx2_func",
            &format!("0x{:04x}", self.meta.local_dx2_func),
        )?;
        s.serialize_field(
            "remote_dx2_func",
            &format!("0x{:04x}", self.meta.remote_dx2_func),
        )?;
        s.serialize_field("state", self.st.state)?;
        s.serialize_field("reason", self.st.reason)?;
        s.serialize_field("n_segs", &self.st.n_segs)?;
        s.serialize_field("hdr_len", &self.st.hdr_len)?;
        s.serialize_field("max_frame", &self.st.max_frame)?;
        let n = (self.st.n_segs as usize).min(2);
        let segs_slice = &self.st.segs[..n];
        struct SegsSeq<'a>(&'a [Ipv6Addr]);
        impl Serialize for SegsSeq<'_> {
            fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
                let mut seq = ser.serialize_seq(Some(self.0.len()))?;
                for ip in self.0 {
                    seq.serialize_element(&ip.to_string())?;
                }
                seq.end()
            }
        }
        s.serialize_field("segs", &SegsSeq(segs_slice))?;
        s.serialize_field("dx2_sid", &format!("{}/64", self.meta.dx2_sid))?;
        s.end()
    }
}

struct L2ServicesSeq<'a> {
    meta: &'a [L2ServiceStaticMeta],
    statuses: &'a [L2ServiceCompactStatus],
}

impl Serialize for L2ServicesSeq<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = self.meta.len().min(self.statuses.len());
        let mut seq = serializer.serialize_seq(Some(len))?;
        for i in 0..len {
            seq.serialize_element(&L2ServiceJsonRow {
                meta: &self.meta[i],
                st: &self.statuses[i],
            })?;
        }
        seq.end()
    }
}

#[derive(Debug, Clone)]
pub struct L2ApiSnapshot {
    pub execution_mode: &'static str,
    pub l2_write_enabled: bool,
    pub pin_dir: Arc<str>,
    pub static_meta: Arc<[L2ServiceStaticMeta]>,
    pub statuses: Arc<[L2ServiceCompactStatus]>,
    pub stats: Option<TeL2PwStatsV1>,
}

impl Default for L2ApiSnapshot {
    fn default() -> Self {
        Self {
            execution_mode: "",
            l2_write_enabled: false,
            pin_dir: Arc::from(""),
            static_meta: Arc::from([]),
            statuses: Arc::from([]),
            stats: None,
        }
    }
}

impl Serialize for L2ApiSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = if self.stats.is_some() { 5 } else { 4 };
        let mut s = serializer.serialize_struct("L2ApiSnapshot", fields)?;
        s.serialize_field("execution_mode", self.execution_mode)?;
        s.serialize_field("l2_write_enabled", &self.l2_write_enabled)?;
        s.serialize_field("pin_dir", &*self.pin_dir)?;
        s.serialize_field(
            "services",
            &L2ServicesSeq {
                meta: &self.static_meta,
                statuses: &self.statuses,
            },
        )?;
        if let Some(ref st) = self.stats {
            s.serialize_field("stats", st)?;
        }
        s.end()
    }
}

/// Planned carrier parameters computed for one `L2ServiceConfig` from its parent policy or Flex-Algo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedL2Carrier {
    pub segs: Vec<Ipv6Addr>,
    pub n_segs: u8,
    pub hdr_len: u16,
    pub max_frame: u16,
    pub flags: u16,
}

/// Computes this node's local `End.DX2` `/64` base IPv6 address for `svc`.
pub(crate) fn local_dx2_sid_addr(cfg: &AgentConfig, svc: &L2ServiceConfig) -> Ipv6Addr {
    let prefix = if svc.color >= 128 {
        cfg.flex_algos
            .iter()
            .find(|f| f.algo == svc.color)
            .map(|f| f.ula_prefix.as_str())
            .unwrap_or(cfg.usid_prefix.as_str())
    } else {
        cfg.usid_prefix.as_str()
    };
    flex_sid_64(prefix, cfg.probe.node_id, svc.local_dx2_func)
        .map(|(sid, _)| sid)
        .unwrap_or(Ipv6Addr::UNSPECIFIED)
}

#[inline]
fn segs_to_pair(segs: &[Ipv6Addr]) -> [Ipv6Addr; 2] {
    [
        segs.first().copied().unwrap_or(Ipv6Addr::UNSPECIFIED),
        segs.get(1).copied().unwrap_or(Ipv6Addr::UNSPECIFIED),
    ]
}

/// Computes the desired Route C L2 carrier segments, `hdr_len`, `max_frame`, and flags for `svc`
/// by multiplexing onto its parent `(egress, color)` policy or Flex-Algo (zero per-PW policy duplication).
pub(crate) fn plan_l2_service_carrier(
    cfg: &AgentConfig,
    svc: &L2ServiceConfig,
    max_usid_containers: u8,
    parent_path_and_inner_mtu: Option<(&AbstractPath, u16)>,
    flex_snaps: &[FlexAlgoStatusSnapshot],
    flex_min_mtu_by_algo: &BTreeMap<u8, u16>,
) -> Result<PlannedL2Carrier, &'static str> {
    let mut flags = TE_L2_FLAG_COUNTERS;
    if svc.vlan_strip {
        flags |= TE_L2_FLAG_VLAN_STRIP;
    }
    if svc.color >= 128 {
        flags |= TE_L2_FLAG_FLEX_CARRIER;
        let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == svc.color) else {
            return Err("flex_algo_missing");
        };
        let ready = flex_snaps.iter().any(|s| {
            s.algo == fa.algo && s.capability_ready && s.participants.contains(&svc.egress.get())
        });
        if !ready {
            return Err("flex_egress_not_ready");
        }
        let min_u = flex_min_mtu_by_algo
            .get(&fa.algo)
            .copied()
            .or(fa.min_link_mtu)
            .unwrap_or(1420);
        let max_frame = min_u.max(1280).saturating_sub(40);
        let (seg, _) = flex_sid_64(&fa.ula_prefix, svc.egress, svc.remote_dx2_func)
            .map_err(|_| "flex_sid_encode_failed")?;
        return Ok(PlannedL2Carrier {
            segs: vec![seg],
            n_segs: 1,
            hdr_len: 54,
            max_frame,
            flags,
        });
    }

    let Some((path, parent_inner_mtu)) = parent_path_and_inner_mtu else {
        return Err("parent_unplanned");
    };
    if path.hops.len() < 2 {
        return Err("parent_path_too_short");
    }
    let segs = encode_usid_carriers(&cfg.usid_prefix, &path.hops[1..], svc.remote_dx2_func)
        .map_err(|_| "carrier_encode_failed")?;
    let n_segs = u8::try_from(segs.len()).map_err(|_| "carrier_count_overflow")?;
    if n_segs > max_usid_containers {
        return Err("exceeds_max_containers");
    }
    let hdr_len = l2_encap_hdr_len(n_segs).ok_or("unsupported_hdr_len")?;
    Ok(PlannedL2Carrier {
        segs,
        n_segs,
        hdr_len,
        max_frame: parent_inner_mtu,
        flags,
    })
}

fn extract_observed_segs(val: &TeL2PwV1) -> Vec<String> {
    let n = (val.n_segs as usize).min(val.segs.len());
    (0..n)
        .map(|i| Ipv6Addr::from(val.segs[i]).to_string())
        .collect()
}

fn observed_matches_planned(
    obs: &TeL2PwV1,
    planned: &PlannedL2Carrier,
    color: u8,
    expected_oif: Option<u32>,
) -> bool {
    if obs.abi_version != TE_L2_ABI_VERSION
        || (obs.flags & TE_L2_FLAG_DROP) != 0
        || obs.flags != planned.flags
        || obs.n_segs != planned.n_segs
        || obs.color != color
        || obs.hdr_len != planned.hdr_len
        || obs.max_frame != planned.max_frame
    {
        return false;
    }
    if let Some(oif) = expected_oif {
        if obs.oif_ifindex != oif {
            return false;
        }
    }
    for (i, seg) in planned.segs.iter().enumerate() {
        if i >= obs.segs.len() || obs.segs[i] != seg.octets() {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PlanSnapshot {
    pub execution_mode: String,
    pub converged: bool,
    pub write_blocked_total: u64,
    pub planned_switches_total: u64,
    pub policies: Vec<PlannedPolicyDiff>,
    pub extra_v4_routes: Vec<String>,
    pub flex_algos: Vec<PlannedFlexDiff>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub planned_transport_switches: Vec<PlannedTransportDiff>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub l2_services: Vec<PlannedL2Diff>,
}

struct ShadowPolicyState {
    rule: PolicyRule,
    route_key: RouteKey,
    sm: AntiFlapState,
    desired: Option<DesiredRoute>,
    summary: String,
    planned_switches: u64,
    last_reason: String,
    degraded: bool,
    frozen: bool,
}

pub(crate) struct ShadowPlanner {
    policies: Vec<ShadowPolicyState>,
    transport_selectors: BTreeMap<NodeId, PeerTransportSelector>,
}

impl ShadowPlanner {
    pub(crate) fn new(cfg: &AgentConfig) -> Self {
        let policies = cfg
            .policies
            .iter()
            .map(|r| {
                let (dst, prefix_len) = parse_ipv4_cidr(&r.dst_prefix).unwrap();
                ShadowPolicyState {
                    rule: r.clone(),
                    route_key: RouteKey {
                        table_id: r.table_id,
                        dst,
                        prefix_len,
                    },
                    sm: AntiFlapState::new(AntiFlapConfig {
                        abs_hysteresis_ms: cfg.hysteresis_abs_ms,
                        rtt_pct_hysteresis: cfg.hysteresis_rtt_pct,
                        confirm_ticks: cfg.confirm_ticks,
                        min_hold_s: cfg.min_hold_s,
                        max_hold_s: cfg.max_hold_s,
                        decay_s: cfg.decay_s,
                        severe_hold_override: cfg.severe_hold_override,
                        use_residual_bw: r.use_residual_bw,
                    }),
                    desired: None,
                    summary: String::new(),
                    planned_switches: 0,
                    last_reason: "unplanned".to_string(),
                    degraded: false,
                    frozen: false,
                }
            })
            .collect();
        let sel_cfg = TransportSelectorConfig::from_agent_config(cfg);
        let mut transport_selectors = BTreeMap::new();
        for adj in &cfg.probe.adjacencies {
            if adj.has_extra_transports() {
                transport_selectors
                    .insert(adj.peer_id, PeerTransportSelector::new(sel_cfg.clone()));
            }
        }
        Self {
            policies,
            transport_selectors,
        }
    }

    /// Evaluates shadow outbound transport selection for one multi-transport adjacency (zero writes).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step_transport(
        &mut self,
        peer_id: NodeId,
        now_s: u64,
        mode: veer_common::TransportMode,
        ref_delay_ms: f64,
        mismatch_fallback: bool,
        plr_frozen: bool,
        candidates: &[TransportCandidateInput],
    ) {
        let Some(sel) = self.transport_selectors.get_mut(&peer_id) else {
            return;
        };
        if let TransportProposal::Switch {
            to,
            reason,
            is_failover,
            ..
        } = sel.propose(
            now_s,
            mode,
            ref_delay_ms,
            mismatch_fallback,
            plr_frozen,
            candidates,
        ) {
            sel.commit_switch(now_s, to, is_failover, reason);
        }
    }

    pub(crate) fn active_hops(&self, pidx: usize) -> Option<Vec<NodeId>> {
        self.policies
            .get(pidx)
            .and_then(|p| p.sm.active.as_ref().map(|a| a.hops.clone()))
    }

    pub(crate) fn total_confirm_set_installs(&self) -> u64 {
        self.policies
            .iter()
            .map(|p| p.sm.confirm_set_installs)
            .sum()
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step_policy(
        &mut self,
        pidx: usize,
        cfg: &AgentConfig,
        backend_ctx: &BackendContext,
        mono_s: u64,
        stats_tick_gen: u64,
        graph: &TopologyGraph,
        sol: Option<&GaugeSolution>,
        all_down: &BTreeSet<NodeId>,
        cand: Option<AbstractPath>,
        degraded: bool,
        nf_frozen: bool,
    ) {
        self.step_policy_scoped(
            pidx,
            cfg,
            backend_ctx,
            mono_s,
            stats_tick_gen,
            graph,
            graph,
            sol,
            all_down,
            cand,
            degraded,
            nf_frozen,
            false,
            0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step_policy_scoped(
        &mut self,
        pidx: usize,
        cfg: &AgentConfig,
        backend_ctx: &BackendContext,
        mono_s: u64,
        stats_tick_gen: u64,
        graph: &TopologyGraph,
        reopt_graph: &TopologyGraph,
        sol: Option<&GaugeSolution>,
        all_down: &BTreeSet<NodeId>,
        cand: Option<AbstractPath>,
        degraded: bool,
        nf_frozen: bool,
        // Holds re-optimisation only; a failover off a dead path still installs.
        uplink_congested: bool,
        extra_confirm_jitter: u32,
    ) {
        let Some(sp) = self.policies.get_mut(pidx) else {
            return;
        };
        sp.degraded = degraded;
        let req_mtu =
            crate::compute::required_underlay_mtu_for_policy(&sp.rule, cfg.default_backend);
        let cap_pen = crate::compute::soft_cap_penalty_for_objective(
            sp.rule.objective,
            sp.rule.min_capacity_mbps,
            sp.rule.low_capacity_penalty_ms,
        );
        let (cur_valid, cur_cost, cur_bw) = match &sp.sm.active {
            Some(cur) => match crate::compute::eval_path_in_graph_pen(
                cur,
                graph,
                all_down,
                sp.rule.use_residual_bw,
                req_mtu,
                cap_pen,
            ) {
                Some((base_c, base_bw)) => {
                    let (c, bw) = crate::compute::eval_path_in_graph_pen(
                        cur,
                        reopt_graph,
                        all_down,
                        sp.rule.use_residual_bw,
                        req_mtu,
                        cap_pen,
                    )
                    .unwrap_or((base_c, base_bw));
                    (true, Some(c), Some(bw))
                }
                None => (false, None, None),
            },
            None => (true, None, None),
        };
        let cur_exc_ms = sp
            .sm
            .active
            .as_ref()
            .and_then(|cur| eval_path_excursion_ms(cur, sol));
        let safe_cand = cand.filter(|c| c.hops.len() >= 2 && !all_down.contains(&c.hops[1]));
        let neg_frozen = crate::compute::is_policy_neg_frozen(
            sol,
            graph.negative_cycle,
            sp.sm.active.as_ref().map(|a| a.hops.as_slice()),
        );
        sp.sm.set_loss_escape(crate::compute::loss_escape_due(
            graph,
            sp.sm.active.as_ref(),
            cur_valid,
            safe_cand.as_ref(),
            sp.rule.max_loss_ratio,
        ));
        match sp.sm.propose_with_options(
            mono_s,
            sp.rule.objective,
            safe_cand,
            cur_valid,
            cur_cost,
            cur_bw,
            neg_frozen || nf_frozen || uplink_congested,
            cur_exc_ms,
            Some(stats_tick_gen),
            extra_confirm_jitter,
        ) {
            Proposal::Install {
                path: chosen,
                reason,
                is_failover,
                ..
            } => {
                if nf_frozen {
                    sp.frozen = true;
                    return;
                }
                let kind = sp.rule.backend.unwrap_or(cfg.default_backend);
                let backend = create_backend(kind);
                if let Ok(desired) = compile_policy_route(
                    backend.as_ref(),
                    backend_ctx,
                    &sp.rule,
                    sp.rule.table_id,
                    sp.route_key.dst,
                    sp.route_key.prefix_len,
                    &chosen,
                ) {
                    let summary = backend.human_summary(&desired);
                    // Commit strictly inside shadow planner (ZERO kernel writes!).
                    sp.sm.commit_install(mono_s, chosen, is_failover);
                    if reason != "initial" {
                        sp.planned_switches += 1;
                    }
                    sp.desired = Some(desired);
                    sp.summary = summary;
                    sp.last_reason = reason;
                    sp.frozen = false;
                }
            }
            Proposal::Frozen(why) => {
                sp.frozen = true;
                sp.last_reason = why;
            }
            Proposal::NoChange => {
                sp.frozen = false;
                if let Some(ref mut active) = sp.sm.active {
                    if let Some(fresh) = graph.summarize_path(&active.hops) {
                        active.min_verified_mtu = fresh.min_verified_mtu;
                        active.all_mtu_verified = fresh.all_mtu_verified;
                    }
                    let kind = sp.rule.backend.unwrap_or(cfg.default_backend);
                    let backend = create_backend(kind);
                    if let Ok(desired) = compile_policy_route(
                        backend.as_ref(),
                        backend_ctx,
                        &sp.rule,
                        sp.rule.table_id,
                        sp.route_key.dst,
                        sp.route_key.prefix_len,
                        active,
                    ) {
                        sp.summary = backend.human_summary(&desired);
                        sp.desired = Some(desired);
                    }
                }
            }
        }
    }

    pub(crate) fn step_flex_policy(
        &mut self,
        pidx: usize,
        cfg: &AgentConfig,
        backend_ctx: &BackendContext,
        fa: &FlexAlgoDef,
        min_mtu: u16,
    ) {
        let Some(sp) = self.policies.get_mut(pidx) else {
            return;
        };
        let sf = sp.rule.service_func.unwrap_or(cfg.service_func);
        match veer_dataplane::compile_flex_policy_route(
            backend_ctx,
            &fa.ula_prefix,
            sp.rule.table_id,
            sp.route_key.dst,
            sp.route_key.prefix_len,
            sp.rule.endpoint,
            sf,
            min_mtu,
        ) {
            Ok(desired) => {
                let changed = sp.desired.as_ref() != Some(&desired);
                if changed && sp.desired.is_some() {
                    sp.planned_switches += 1;
                }
                let backend = create_backend(sp.rule.backend.unwrap_or(cfg.default_backend));
                sp.summary = backend.human_summary(&desired);
                sp.desired = Some(desired);
                sp.last_reason = format!("flex_algo_{}", fa.algo);
            }
            Err(e) => {
                eprintln!("WARN simulate flex policy '{}': {e}", sp.rule.name);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_snapshot<F>(
        &self,
        cfg: &AgentConfig,
        converged: bool,
        write_blocked_total: u64,
        desired_keys: &BTreeSet<RouteKey>,
        kernel_v4: &BTreeMap<RouteKey, ObservedRoute>,
        flex_plans: &[std::sync::Arc<FlexDataplanePlan>],
        kernel_v6_by_algo: &BTreeMap<u8, BTreeMap<RouteKeyV6, ObservedV6Route>>,
        resolve_oif: F,
    ) -> PlanSnapshot
    where
        F: Fn(&str) -> Option<u32>,
    {
        let mut policies = Vec::with_capacity(self.policies.len());
        let mut planned_switches_total = 0u64;
        for sp in &self.policies {
            planned_switches_total += sp.planned_switches;
            let kind = sp.rule.backend.unwrap_or(cfg.default_backend);
            let kernel_present = kernel_v4.contains_key(&sp.route_key);
            let (diff_status, diff_detail) = match &sp.desired {
                None => ("unplanned".to_string(), None),
                Some(desired) => {
                    if !kernel_present {
                        (
                            "missing".to_string(),
                            Some("route not present in kernel".to_string()),
                        )
                    } else {
                        match resolve_oif(&desired.oif_name) {
                            Some(oif) => match check_observed_v4_route(desired, oif, kernel_v4) {
                                Ok(()) => ("in_sync".to_string(), None),
                                Err(e) => ("mismatch".to_string(), Some(e)),
                            },
                            None => (
                                "mismatch".to_string(),
                                Some(format!("oif '{}' not present in netns", desired.oif_name)),
                            ),
                        }
                    }
                }
            };
            policies.push(PlannedPolicyDiff {
                name: sp.rule.name.clone(),
                endpoint: sp.rule.endpoint.get(),
                color: sp.rule.color.0,
                table_id: sp.rule.table_id,
                dst_prefix: sp.rule.dst_prefix.clone(),
                backend: kind.as_str().to_string(),
                diff_status,
                planned_hops: sp
                    .sm
                    .active
                    .as_ref()
                    .map(|a| a.hops.iter().map(|h| h.get()).collect())
                    .unwrap_or_default(),
                planned_cost_ms: sp.sm.active.as_ref().map(|a| a.cost_ms),
                planned_summary: sp.summary.clone(),
                planned_switches: sp.planned_switches,
                last_reason: sp.last_reason.clone(),
                kernel_present,
                diff_detail,
            });
        }

        let extra_v4_routes: Vec<String> = kernel_v4
            .keys()
            .filter(|k| !desired_keys.contains(*k))
            .map(|k| format!("table={} {}/{}", k.table_id, k.dst, k.prefix_len))
            .collect();

        let mut flex_algos = Vec::with_capacity(flex_plans.len());
        for plan in flex_plans {
            let (_, _, _, tid, proto) = plan.rule;
            let algo = cfg
                .flex_algos
                .iter()
                .find(|f| f.table_id == tid && f.route_proto == proto)
                .map(|f| f.algo)
                .unwrap_or(0);
            let existing = kernel_v6_by_algo.get(&algo).cloned().unwrap_or_default();
            let mut missing = 0usize;
            let mut mismatch = 0usize;
            let mut in_sync = 0usize;
            for route in std::iter::once(&plan.unreachable_guard)
                .chain(plan.local_sids.iter())
                .chain(plan.plr_first_hop_routes.iter())
                .chain(plan.dest_routes.iter())
            {
                let key = RouteKeyV6 {
                    table_id: route.table_id,
                    dst: route.dst,
                    prefix_len: route.prefix_len,
                };
                if !existing.contains_key(&key) {
                    missing += 1;
                } else {
                    let exp_oif = route.oif_name.as_deref().and_then(&resolve_oif);
                    if route.oif_name.is_some() && exp_oif.is_none() {
                        mismatch += 1;
                    } else if check_observed_v6_route(route, exp_oif, &existing).is_ok() {
                        in_sync += 1;
                    } else {
                        mismatch += 1;
                    }
                }
            }
            let extra = compute_stale_v6_keys(plan, &existing).len();
            flex_algos.push(PlannedFlexDiff {
                algo,
                table_id: tid,
                route_proto: proto,
                missing,
                extra,
                mismatch,
                in_sync,
            });
        }

        let mut planned_transport_switches = Vec::new();
        for adj in &cfg.probe.adjacencies {
            if let Some(sel) = self.transport_selectors.get(&adj.peer_id) {
                let planned_id = sel.committed;
                let planned_iface = adj
                    .transport_by_id(planned_id)
                    .map(|t| t.iface)
                    .unwrap_or_else(|| adj.iface.clone());
                let diff_status = if planned_id == TransportId::PRIMARY {
                    "in_sync".to_string()
                } else {
                    "switch_planned".to_string()
                };
                planned_switches_total += sel.total_switches;
                planned_transport_switches.push(PlannedTransportDiff {
                    peer_id: adj.peer_id.get(),
                    peer_name: adj.peer_name.clone(),
                    mode: adj.transport_mode.as_str().to_string(),
                    current_tx_id: TransportId::PRIMARY.get(),
                    current_iface: adj.iface.clone(),
                    planned_tx_id: planned_id.get(),
                    planned_iface,
                    planned_switches: sel.total_switches,
                    last_reason: sel.last_reason.to_string(),
                    diff_status,
                });
            }
        }

        PlanSnapshot {
            execution_mode: ExecutionMode::Simulate.as_str().to_string(),
            converged,
            write_blocked_total,
            planned_switches_total,
            policies,
            extra_v4_routes,
            flex_algos,
            planned_transport_switches,
            l2_services: Vec::new(),
        }
    }

    /// Computes read-only Simulate `PlannedL2Diff` and compact `/v1/l2` status snapshots for all
    /// configured `[[l2_services]]` multiplexed onto shadow parent policies / Flex-Algos.
    /// Gate W4 P2-13: Checks egress `CAP16_END_DX2` and surfaces stale keys in `observed_l2` as
    /// `action = "delete_stale"`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_l2_diffs_and_status<F, E>(
        &self,
        cfg: &AgentConfig,
        max_usid_containers: u8,
        flex_snaps: &[FlexAlgoStatusSnapshot],
        flex_min_mtu_by_algo: &BTreeMap<u8, u16>,
        observed_l2: &BTreeMap<TeL2PwKeyV1, TeL2PwV1>,
        egress_has_dx2: E,
        resolve_oif: F,
    ) -> (Vec<PlannedL2Diff>, Arc<[L2ServiceCompactStatus]>)
    where
        F: Fn(&str) -> Option<u32>,
        E: Fn(NodeId) -> bool,
    {
        let mut diffs = Vec::with_capacity(cfg.l2_services.len());
        let mut statuses = Vec::with_capacity(cfg.l2_services.len());
        let sr_oif = resolve_oif(&cfg.sr_dev);
        let mut expected_keys = BTreeSet::new();
        let mut ac_has_port_mode = BTreeSet::new();
        let mut ac_has_vlan = BTreeSet::new();
        for svc in &cfg.l2_services {
            if let Some(ifidx) = resolve_oif(&svc.ac_iface) {
                expected_keys.insert(TeL2PwKeyV1 {
                    ifindex: ifidx,
                    vlan: svc.vlan,
                    pad: 0,
                });
                if svc.vlan == 0 {
                    ac_has_port_mode.insert(ifidx);
                } else {
                    ac_has_vlan.insert(ifidx);
                }
            }
        }
        // Gate W4 P2-16: VLAN-only ACs expect a sentinel `(ifidx, 0)` DROP entry.
        for ifidx in ac_has_vlan {
            if !ac_has_port_mode.contains(&ifidx) {
                expected_keys.insert(TeL2PwKeyV1 {
                    ifindex: ifidx,
                    vlan: 0,
                    pad: 0,
                });
            }
        }

        for svc in &cfg.l2_services {
            let parent_pair = if svc.color < 128 {
                self.policies
                    .iter()
                    .find(|sp| {
                        sp.rule.endpoint == svc.egress
                            && sp.rule.color.0 == svc.color
                            && sp.rule.objective != ObjectiveKind::FlexAlgo
                    })
                    .and_then(|sp| {
                        let path = sp.sm.active.as_ref()?;
                        let inner_mtu = sp.desired.as_ref().map(|d| d.inner_mtu)?;
                        Some((path, inner_mtu))
                    })
            } else {
                None
            };

            let obs = resolve_oif(&svc.ac_iface).and_then(|ifidx| {
                observed_l2.get(&TeL2PwKeyV1 {
                    ifindex: ifidx,
                    vlan: svc.vlan,
                    pad: 0,
                })
            });
            let old_segs = obs.map(extract_observed_segs).unwrap_or_default();

            let planned_res = if !egress_has_dx2(svc.egress) {
                Err("egress_no_end_dx2")
            } else {
                plan_l2_service_carrier(
                    cfg,
                    svc,
                    max_usid_containers,
                    parent_pair,
                    flex_snaps,
                    flex_min_mtu_by_algo,
                )
            };

            match planned_res {
                Ok(planned) => {
                    let new_segs: Vec<String> =
                        planned.segs.iter().map(ToString::to_string).collect();
                    let (action, sim_reason) = match obs {
                        None => ("install", "simulate_install"),
                        Some(o) if observed_matches_planned(o, &planned, svc.color, sr_oif) => {
                            ("in_sync", "simulate_in_sync")
                        }
                        Some(_) => ("update", "simulate_update"),
                    };
                    diffs.push(PlannedL2Diff {
                        service: svc.name.clone(),
                        egress: svc.egress.get(),
                        color: svc.color,
                        old_segs,
                        new_segs,
                        max_frame: planned.max_frame,
                        action: action.to_string(),
                    });
                    statuses.push(L2ServiceCompactStatus {
                        state: "simulated",
                        reason: sim_reason,
                        n_segs: planned.n_segs,
                        hdr_len: planned.hdr_len,
                        max_frame: planned.max_frame,
                        segs: segs_to_pair(&planned.segs),
                    });
                }
                Err(reason) => {
                    let action = match obs {
                        Some(o) if (o.flags & TE_L2_FLAG_DROP) == 0 => "drop_down",
                        _ => "unplanned",
                    };
                    diffs.push(PlannedL2Diff {
                        service: svc.name.clone(),
                        egress: svc.egress.get(),
                        color: svc.color,
                        old_segs,
                        new_segs: Vec::new(),
                        max_frame: 0,
                        action: action.to_string(),
                    });
                    statuses.push(L2ServiceCompactStatus {
                        state: "down",
                        reason,
                        n_segs: 0,
                        hdr_len: 0,
                        max_frame: 0,
                        segs: [Ipv6Addr::UNSPECIFIED; 2],
                    });
                }
            }
        }
        // Gate W4 P2-13: Surface stale pinned map keys not belonging to any configured service.
        for (k, v) in observed_l2 {
            if !expected_keys.contains(k) {
                diffs.push(PlannedL2Diff {
                    service: format!("stale(ifindex={},vlan={})", k.ifindex, k.vlan),
                    egress: 0,
                    color: v.color,
                    old_segs: extract_observed_segs(v),
                    new_segs: Vec::new(),
                    max_frame: 0,
                    action: "delete_stale".to_string(),
                });
            }
        }
        (diffs, statuses.into())
    }
}

/// Builds compact `/v1/l2` status snapshots for non-Simulate modes (`Observe` or disabled `Apply`).
pub(crate) fn build_non_simulate_l2_status(
    mode: ExecutionMode,
    cfg: &AgentConfig,
    max_usid_containers: u8,
    policies: &[PolicyRuntime],
    flex_snaps: &[FlexAlgoStatusSnapshot],
    flex_min_mtu_by_algo: &BTreeMap<u8, u16>,
) -> Arc<[L2ServiceCompactStatus]> {
    let mut out = Vec::with_capacity(cfg.l2_services.len());
    for svc in &cfg.l2_services {
        let parent_pair = if svc.color < 128 {
            policies
                .iter()
                .find(|p| {
                    p.rule.endpoint == svc.egress
                        && p.rule.color.0 == svc.color
                        && p.rule.objective != ObjectiveKind::FlexAlgo
                })
                .and_then(|p| {
                    let path = p.sm.active.as_ref()?;
                    let inner_mtu = p.last_desired.as_ref().map(|d| d.inner_mtu)?;
                    Some((path, inner_mtu))
                })
        } else {
            None
        };
        let (state, reason, n_segs, hdr_len, max_frame, segs) = match plan_l2_service_carrier(
            cfg,
            svc,
            max_usid_containers,
            parent_pair,
            flex_snaps,
            flex_min_mtu_by_algo,
        ) {
            Ok(p) => {
                let seg_pair = segs_to_pair(&p.segs);
                if mode == ExecutionMode::Observe {
                    (
                        "observe_only",
                        "observe_mode",
                        p.n_segs,
                        p.hdr_len,
                        p.max_frame,
                        seg_pair,
                    )
                } else if !cfg.l2_write_enabled {
                    (
                        "down",
                        "l2_write_disabled",
                        p.n_segs,
                        p.hdr_len,
                        p.max_frame,
                        seg_pair,
                    )
                } else {
                    (
                        "down",
                        "awaiting_l2_install",
                        p.n_segs,
                        p.hdr_len,
                        p.max_frame,
                        seg_pair,
                    )
                }
            }
            Err(why) => {
                let st = if mode == ExecutionMode::Observe {
                    "observe_only"
                } else {
                    "down"
                };
                (st, why, 0, 0, 0, [Ipv6Addr::UNSPECIFIED; 2])
            }
        };
        out.push(L2ServiceCompactStatus {
            state,
            reason,
            n_segs,
            hdr_len,
            max_frame,
            segs,
        });
    }
    out.into()
}

pub(crate) fn build_non_simulate_plan_snapshot(
    mode: ExecutionMode,
    cfg: &AgentConfig,
    converged: bool,
    write_blocked_total: u64,
    policies: &[PolicyRuntime],
    desired_keys: &BTreeSet<RouteKey>,
    kernel_v4: Option<&BTreeMap<RouteKey, ObservedRoute>>,
) -> PlanSnapshot {
    let mut out = Vec::with_capacity(policies.len());
    let mut total_sw = 0u64;
    for p in policies {
        total_sw += p.runtime_switches;
        let kind = p.rule.backend.unwrap_or(cfg.default_backend);
        // Not the raw `in_sync`: a route due for a rewrite is not vouched for.
        let in_sync = p.audit_in_sync();
        let kernel_present = match (mode, kernel_v4) {
            (ExecutionMode::Apply, Some(kv4)) => {
                kv4.contains_key(&p.route_key) || (in_sync && p.last_desired.is_some())
            }
            (ExecutionMode::Apply, None) => in_sync && p.last_desired.is_some(),
            (_, Some(kv4)) => kv4.contains_key(&p.route_key),
            (_, None) => false,
        };
        let diff_status = match mode {
            ExecutionMode::Observe => "observe_only".to_string(),
            ExecutionMode::Apply => {
                if in_sync && kernel_present {
                    "in_sync".to_string()
                } else if !kernel_present && p.sm.active.is_some() {
                    "missing".to_string()
                } else if p.sm.active.is_none() {
                    "unplanned".to_string()
                } else {
                    "mismatch".to_string()
                }
            }
            ExecutionMode::Simulate => "unplanned".to_string(),
        };
        out.push(PlannedPolicyDiff {
            name: p.rule.name.clone(),
            endpoint: p.rule.endpoint.get(),
            color: p.rule.color.0,
            table_id: p.rule.table_id,
            dst_prefix: p.rule.dst_prefix.clone(),
            backend: kind.as_str().to_string(),
            diff_status,
            planned_hops: p
                .sm
                .active
                .as_ref()
                .map(|a| a.hops.iter().map(|h| h.get()).collect())
                .unwrap_or_default(),
            planned_cost_ms: p.sm.active.as_ref().map(|a| a.cost_ms),
            planned_summary: p.last_summary.clone(),
            planned_switches: p.runtime_switches,
            last_reason: mode.as_str().to_string(),
            kernel_present,
            diff_detail: None,
        });
    }
    let extra_v4_routes: Vec<String> = kernel_v4
        .map(|kv4| {
            kv4.keys()
                .filter(|k| !desired_keys.contains(*k))
                .map(|k| format!("table={} {}/{}", k.table_id, k.dst, k.prefix_len))
                .collect()
        })
        .unwrap_or_default();
    PlanSnapshot {
        execution_mode: mode.as_str().to_string(),
        converged,
        write_blocked_total,
        planned_switches_total: total_sw,
        policies: out,
        extra_v4_routes,
        flex_algos: Vec::new(),
        planned_transport_switches: Vec::new(),
        l2_services: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use veer_cspf::GraphEdge;

    fn mk_cfg() -> AgentConfig {
        let raw = r#"{
            "execution_mode": "simulate",
            "hysteresis_abs_ms": 3.0,
            "confirm_ticks": 2,
            "min_hold_s": 10,
            "policies": [{
                "name": "b-to-a-c10",
                "endpoint": 1,
                "color": 10,
                "objective": "min-latency",
                "dst_prefix": "10.99.1.0/24",
                "table_id": 1010
            }],
            "probe": {
                "node_id": 2,
                "node_name": "b",
                "netns": "srv6-lab",
                "metrics_bind": "127.0.0.1:19186",
                "psk_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            }
        }"#;
        serde_json::from_str(raw).unwrap()
    }

    fn mk_graph(ba_ms: f64) -> TopologyGraph {
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let mk_e = |d: f64| GraphEdge {
            delay_ms: d,
            jitter_ms: 0.1,
            loss_ratio: 0.0,
            rtt_ms: d * 2.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut g = TopologyGraph::new();
        g.insert_edge(n2, n1, mk_e(ba_ms));
        g.insert_edge(n1, n2, mk_e(20.0));
        g.insert_edge(n2, n3, mk_e(15.0));
        g.insert_edge(n3, n1, mk_e(15.0));
        g
    }

    fn mk_path(hops: &[u16], cost: f64) -> AbstractPath {
        AbstractPath {
            hops: hops.iter().map(|&h| NodeId::new(h).unwrap()).collect(),
            cost_ms: cost,
            path_rtt_ms: cost * 2.0,
            min_capacity_mbps: 100.0,
            min_residual_mbps: 100.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        }
    }

    #[test]
    fn shadow_planner_tracks_hysteresis_switch_and_diffs_missing_and_extra() {
        let cfg = mk_cfg();
        let bctx = BackendContext {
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
        let mut planner = ShadowPlanner::new(&cfg);
        let g_init = mk_graph(20.0);
        // Initial install in shadow planner: B -> A direct (20 ms).
        planner.step_policy(
            0,
            &cfg,
            &bctx,
            0,
            1,
            &g_init,
            None,
            &BTreeSet::new(),
            Some(mk_path(&[2, 1], 20.0)),
            false,
            false,
        );
        assert_eq!(
            planner.active_hops(0),
            Some(vec![NodeId::new(2).unwrap(), NodeId::new(1).unwrap()])
        );

        // Modest margin (35 ms vs B -> C -> A 30 ms, margin = 5 ms vs 4 ms threshold -> requires 2 confirms).
        let g_deg = mk_graph(35.0);
        let via_c = mk_path(&[2, 3, 1], 30.0);
        planner.step_policy(
            0,
            &cfg,
            &bctx,
            20,
            2,
            &g_deg,
            None,
            &BTreeSet::new(),
            Some(via_c.clone()),
            false,
            false,
        );
        assert_eq!(planner.policies[0].planned_switches, 0);
        planner.step_policy(
            0,
            &cfg,
            &bctx,
            21,
            3,
            &g_deg,
            None,
            &BTreeSet::new(),
            Some(via_c),
            false,
            false,
        );
        assert_eq!(planner.policies[0].planned_switches, 1);
        assert_eq!(
            planner.active_hops(0),
            Some(vec![
                NodeId::new(2).unwrap(),
                NodeId::new(3).unwrap(),
                NodeId::new(1).unwrap()
            ])
        );

        // Kernel is empty except one orphan route -> policy reported as "missing", orphan as "extra".
        let mut desired_keys = BTreeSet::new();
        desired_keys.insert(RouteKey {
            table_id: 1010,
            dst: Ipv4Addr::new(10, 99, 1, 0),
            prefix_len: 24,
        });
        let orphan_key = RouteKey {
            table_id: 1099,
            dst: Ipv4Addr::new(10, 99, 9, 0),
            prefix_len: 24,
        };
        let mut kernel_v4 = BTreeMap::new();
        kernel_v4.insert(
            orphan_key.clone(),
            ObservedRoute {
                key: orphan_key,
                proto: 199,
                rtm_type: 1,
                scope: 0,
                oif_index: 5,
                gateway: None,
                mtu: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                mpls_labels: Vec::new(),
            },
        );
        let snap = planner.build_snapshot(
            &cfg,
            true,
            0,
            &desired_keys,
            &kernel_v4,
            &[],
            &BTreeMap::new(),
            |_| Some(5),
        );
        assert_eq!(snap.execution_mode, "simulate");
        assert_eq!(snap.write_blocked_total, 0);
        assert_eq!(snap.planned_switches_total, 1);
        assert_eq!(snap.policies[0].diff_status, "missing");
        assert_eq!(snap.policies[0].planned_hops, vec![2, 3, 1]);
        assert_eq!(
            snap.extra_v4_routes,
            vec!["table=1099 10.99.9.0/24".to_string()]
        );
    }

    #[test]
    fn shadow_planner_fails_over_under_uplink_congestion() {
        let cfg = mk_cfg();
        let bctx = BackendContext {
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
        let mut planner = ShadowPlanner::new(&cfg);
        let mut g = mk_graph(20.0);
        let step = |planner: &mut ShadowPlanner, g: &TopologyGraph, t: u64, cand| {
            planner.step_policy_scoped(
                0,
                &cfg,
                &bctx,
                t,
                t + 1,
                g,
                g,
                None,
                &BTreeSet::new(),
                Some(cand),
                false,
                false,
                true,
                0,
            );
        };
        step(&mut planner, &g, 0, mk_path(&[2, 1], 20.0));
        g.edges.remove(&veer_common::EdgeKey::new(
            NodeId::new(2).unwrap(),
            NodeId::new(1).unwrap(),
        ));
        step(&mut planner, &g, 1, mk_path(&[2, 3, 1], 30.0));
        assert_eq!(planner.active_hops(0), Some(mk_path(&[2, 3, 1], 30.0).hops));
        assert_eq!(planner.policies[0].last_reason, "failover");
    }

    #[test]
    fn apply_mode_plan_reports_in_sync_on_non_dump_ticks() {
        let cfg = mk_cfg();
        let rule = cfg.policies[0].clone();
        let (dst, prefix_len) = parse_ipv4_cidr(&rule.dst_prefix).unwrap();
        let route_key = RouteKey {
            table_id: rule.table_id,
            dst,
            prefix_len,
        };
        let mut p = PolicyRuntime {
            rule: rule.clone(),
            route_key: route_key.clone(),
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
        let path = mk_path(&[2, 1], 20.0);
        let bctx = BackendContext {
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
        let backend = create_backend(cfg.default_backend);
        let desired = compile_policy_route(
            backend.as_ref(),
            &bctx,
            &p.rule,
            p.rule.table_id,
            p.route_key.dst,
            p.route_key.prefix_len,
            &path,
        )
        .unwrap();
        p.sm.commit_install(10, path, false);
        p.last_desired = Some(desired);
        p.in_sync = true;

        let mut desired_keys = BTreeSet::new();
        desired_keys.insert(route_key);

        // On non-audit ticks (kernel_v4 = None), a 2PC-verified in-sync Apply policy must report "in_sync".
        let snap_ok = build_non_simulate_plan_snapshot(
            ExecutionMode::Apply,
            &cfg,
            true,
            0,
            std::slice::from_ref(&p),
            &desired_keys,
            None,
        );
        assert_eq!(snap_ok.policies[0].diff_status, "in_sync");
        assert!(snap_ok.policies[0].kernel_present);

        // If 2PC / audit sets in_sync = false without a matching dump, report "missing".
        p.in_sync = false;
        let snap_missing = build_non_simulate_plan_snapshot(
            ExecutionMode::Apply,
            &cfg,
            true,
            0,
            std::slice::from_ref(&p),
            &desired_keys,
            None,
        );
        assert_eq!(snap_missing.policies[0].diff_status, "missing");
        assert!(!snap_missing.policies[0].kernel_present);

        // A route due for a rewrite, as after a relink, leaves in_sync set for the L2 followers but
        // is not vouched for here: only a dump that lists it says it is there.
        p.in_sync = true;
        p.route_rewrite_due = true;
        let listed = BTreeMap::from([(
            p.route_key.clone(),
            ObservedRoute {
                key: p.route_key.clone(),
                proto: 199,
                rtm_type: 1,
                scope: 0,
                oif_index: 7,
                gateway: None,
                mtu: None,
                encap_type: None,
                seg6_mode: None,
                seg6_segs: Vec::new(),
                mpls_labels: Vec::new(),
            },
        )]);
        for (dump, status, present) in [
            (None, "missing", false),
            (Some(&BTreeMap::new()), "missing", false),
            (Some(&listed), "mismatch", true),
        ] {
            let snap = build_non_simulate_plan_snapshot(
                ExecutionMode::Apply,
                &cfg,
                true,
                0,
                std::slice::from_ref(&p),
                &desired_keys,
                dump,
            );
            assert_eq!(snap.policies[0].diff_status, status);
            assert_eq!(snap.policies[0].kernel_present, present);
        }
    }

    #[test]
    fn simulate_flex_policy_uses_min_link_mtu() {
        let mut cfg = mk_cfg();
        cfg.flex_algos.push(FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: Some(1380),
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        });
        cfg.policies[0].objective = veer_common::ObjectiveKind::FlexAlgo;
        cfg.policies[0].flex_algo = Some(128);
        let bctx = BackendContext {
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
        let mut planner = ShadowPlanner::new(&cfg);
        let fa = &cfg.flex_algos[0];
        let eff_mtu = fa.min_link_mtu.unwrap_or(1420);
        planner.step_flex_policy(0, &cfg, &bctx, fa, eff_mtu);
        let desired = planner.policies[0].desired.as_ref().expect("flex desired");
        // 1380 underlay - 40 real_overhead = 1340 inner; + 64 headroom = 1404 route_mtu.
        assert_eq!(desired.inner_mtu, 1340);
        assert_eq!(desired.route_mtu, 1404);
    }

    #[test]
    fn l2_simulate_diff_golden() {
        let raw = r#"
execution_mode = "simulate"
default_backend = "srv6-usid"
usid_prefix = "fd7e:7e00"
sr_dev = "sr0"
hysteresis_abs_ms = 3.0
confirm_ticks = 1
min_hold_s = 10

[probe]
node_id = 2
node_name = "pe2"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 1
peer_name = "pe1"
iface = "wg-pe1"
local_addr = "10.98.21.2"
remote_addr = "10.98.21.1"
remote_addr6 = "fd7e:7e01:21::1"
configured_mtu = 1420
capacity_mbps = 500.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1601
route_proto = 201
min_link_mtu = 1400

[[policies]]
name = "b-to-a-c10"
endpoint = 1
color = 10
objective = "min-latency"
dst_prefix = "10.99.1.0/24"
table_id = 1010

[[l2_services]]
name = "eline-a"
egress = 1
color = 10
ac_iface = "ac0"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801

[[l2_services]]
name = "eline-vlan100"
egress = 1
color = 10
ac_iface = "ac0"
vlan = 100
vlan_strip = true
local_dx2_func = 0xF802
remote_dx2_func = 0xF802

[[l2_services]]
name = "eline-flex"
egress = 1
color = 128
ac_iface = "ac1"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF803
remote_dx2_func = 0xF803
"#;
        let cfg = AgentConfig::from_toml_str(raw).unwrap();
        let bctx = BackendContext {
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
        let mut planner = ShadowPlanner::new(&cfg);
        let g = mk_graph(20.0);
        // Install parent policy path [2, 3, 1] in shadow planner.
        planner.step_policy(
            0,
            &cfg,
            &bctx,
            0,
            1,
            &g,
            None,
            &BTreeSet::new(),
            Some(mk_path(&[2, 3, 1], 30.0)),
            false,
            false,
        );
        let flex_snaps = vec![FlexAlgoStatusSnapshot {
            algo: 128,
            table_id: 1601,
            route_proto: 201,
            capability_ready: true,
            participating: true,
            participants: vec![1, 2],
            used_rtt_fallback: false,
            min_cycle_weight: 0.0,
            repairs_direct_lfa: 0,
            repairs_protected: 0,
            repairs_unencodable: 0,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: false,
            plr_failed_neighbors: Vec::new(),
        }];
        let mut flex_mtus = BTreeMap::new();
        flex_mtus.insert(128u8, 1400u16);

        let resolve_if = |name: &str| match name {
            "sr0" => Some(5u32),
            "ac0" => Some(10u32),
            "ac1" => Some(11u32),
            _ => None,
        };

        // Pre-seed observed kernel map:
        // - eline-a (ac0, vlan=0): exact match -> "in_sync"
        // - eline-vlan100 (ac0, vlan=100): stale direct carrier fd7e:7e00:1:f802:: -> "update"
        // - eline-flex (ac1, vlan=0): missing -> "install"
        let mut obs = BTreeMap::new();
        let seg_a: Ipv6Addr = "fd7e:7e00:3:1:f801::".parse().unwrap();
        let seg_b_old: Ipv6Addr = "fd7e:7e00:1:f802::".parse().unwrap();
        obs.insert(
            TeL2PwKeyV1 {
                ifindex: 10,
                vlan: 0,
                pad: 0,
            },
            TeL2PwV1 {
                abi_version: TE_L2_ABI_VERSION,
                flags: TE_L2_FLAG_COUNTERS,
                n_segs: 1,
                color: 10,
                hdr_len: 54,
                max_frame: 1380,
                oif_ifindex: 5,
                src6: [0; 16],
                segs: [seg_a.octets(), [0; 16], [0; 16]],
            },
        );
        obs.insert(
            TeL2PwKeyV1 {
                ifindex: 10,
                vlan: 100,
                pad: 0,
            },
            TeL2PwV1 {
                abi_version: TE_L2_ABI_VERSION,
                flags: TE_L2_FLAG_COUNTERS | TE_L2_FLAG_VLAN_STRIP,
                n_segs: 1,
                color: 10,
                hdr_len: 54,
                max_frame: 1380,
                oif_ifindex: 5,
                src6: [0; 16],
                segs: [seg_b_old.octets(), [0; 16], [0; 16]],
            },
        );

        let static_meta = build_l2_static_meta(&cfg);
        let (diffs, statuses) = planner.build_l2_diffs_and_status(
            &cfg,
            1,
            &flex_snaps,
            &flex_mtus,
            &obs,
            |_| true,
            resolve_if,
        );
        assert_eq!(diffs.len(), 3);
        assert_eq!(statuses.len(), 3);

        // 1. eline-a: in_sync on multiplexed [2, 3, 1] -> fd7e:7e00:3:1:f801::, max_frame=1380
        assert_eq!(diffs[0].service, "eline-a");
        assert_eq!(diffs[0].action, "in_sync");
        assert_eq!(diffs[0].new_segs, vec!["fd7e:7e00:3:1:f801::"]);
        assert_eq!(diffs[0].max_frame, 1380);
        // 2. eline-vlan100: update from stale direct carrier to [2, 3, 1] -> fd7e:7e00:3:1:f802::
        assert_eq!(diffs[1].service, "eline-vlan100");
        assert_eq!(diffs[1].action, "update");
        assert_eq!(diffs[1].old_segs, vec!["fd7e:7e00:1:f802::"]);
        assert_eq!(diffs[1].new_segs, vec!["fd7e:7e00:3:1:f802::"]);
        assert_eq!(diffs[1].max_frame, 1380);
        // 3. eline-flex: install 40 B Flex carrier fd7e:7e80:1:f803::, max_frame=1400-40=1360
        assert_eq!(diffs[2].service, "eline-flex");
        assert_eq!(diffs[2].action, "install");
        assert_eq!(diffs[2].old_segs, Vec::<String>::new());
        assert_eq!(diffs[2].new_segs, vec!["fd7e:7e80:1:f803::"]);
        assert_eq!(diffs[2].max_frame, 1360);
        assert_eq!(
            format!("{}/64", static_meta[2].dx2_sid),
            "fd7e:7e80:2:f803::/64"
        );

        // Gate W4 P2-13: Missing egress CAP16_END_DX2 emits drop_down/unplanned and extra map keys
        // emit delete_stale.
        obs.insert(
            TeL2PwKeyV1 {
                ifindex: 99,
                vlan: 200,
                pad: 0,
            },
            TeL2PwV1 {
                abi_version: TE_L2_ABI_VERSION,
                flags: TE_L2_FLAG_COUNTERS,
                n_segs: 1,
                color: 10,
                hdr_len: 54,
                max_frame: 1380,
                oif_ifindex: 5,
                src6: [0; 16],
                segs: [seg_a.octets(), [0; 16], [0; 16]],
            },
        );
        let (diffs_no_dx2, statuses_no_dx2) = planner.build_l2_diffs_and_status(
            &cfg,
            1,
            &flex_snaps,
            &flex_mtus,
            &obs,
            |_| false,
            resolve_if,
        );
        assert_eq!(diffs_no_dx2[0].action, "drop_down");
        assert_eq!(statuses_no_dx2[0].reason, "egress_no_end_dx2");
        assert!(diffs_no_dx2
            .iter()
            .any(|d| d.action == "delete_stale" && d.service == "stale(ifindex=99,vlan=200)"));

        // When Flex egress drops out while an entry exists in kernel map -> action == "drop_down".
        obs.insert(
            TeL2PwKeyV1 {
                ifindex: 11,
                vlan: 0,
                pad: 0,
            },
            TeL2PwV1 {
                abi_version: TE_L2_ABI_VERSION,
                flags: TE_L2_FLAG_COUNTERS | TE_L2_FLAG_FLEX_CARRIER,
                n_segs: 1,
                color: 128,
                hdr_len: 54,
                max_frame: 1360,
                oif_ifindex: 5,
                src6: [0; 16],
                segs: [
                    "fd7e:7e80:1:f803::".parse::<Ipv6Addr>().unwrap().octets(),
                    [0; 16],
                    [0; 16],
                ],
            },
        );
        let (diffs_down, statuses_down) =
            planner.build_l2_diffs_and_status(&cfg, 1, &[], &flex_mtus, &obs, |_| true, resolve_if);
        assert_eq!(diffs_down[2].action, "drop_down");
        assert_eq!(diffs_down[2].new_segs, Vec::<String>::new());
        assert_eq!(statuses_down[2].state, "down");
        assert_eq!(statuses_down[2].reason, "flex_egress_not_ready");
    }
}
