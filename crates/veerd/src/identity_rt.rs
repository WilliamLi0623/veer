// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime integration of `veer/v3` Ed25519/X25519 node identity, dedup-before-verify RX,
//! and E3 single-epoch negotiation (`O5`, Veer v0.6.0).

use crate::flex_runtime::FlexAlgoRuntime;
use crate::transport_runtime::EdgeTransportDb;
use crate::wg_nat::WgNatRuntime;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use veer_common::{
    decode_csnp_payload, decode_metric_lsa_payload, decode_packet_with_cache,
    decode_structure_ack_payload, decode_structure_lsa_payload, decode_v3_legacy_payload,
    decrement_v3_ttl_in_place, default_ua_sid, derive_pair_mac_pq_key, encode_metric_refresh_hint,
    encode_structure_refresh_hint, encode_v3_csnp, encode_v3_metric_lsa, encode_v3_structure_ack,
    encode_v3_structure_lsa, parse_hex_32, read_persisted_registry_state, running_kernel_release,
    stage0_end_dx2_verified_for_kernel, stage0_multi_container_verified_for_kernel,
    verify_v3_flooded_frame_from_peer, verify_v3_p2p_frame_keys, wrap_v2_wire_as_v3_flooded,
    wrap_v2_wire_as_v3_p2p, write_persisted_registry_state_atomic, write_state_file_atomic,
    ActiveWireEpoch, AgentConfig, CsnpPacket, EdgeLsaEntry, IdentityMode, IdentityVerifyCounters,
    IngressVerifyDamper, MeshRegistry, MetricAdjEntry, MetricLsaPacket, MsgType, NodeId,
    NodeIdentity, NodeKeyCache, OriginVerifyLimiter, Packet, PairMacCounters, PairMacKeyKind,
    StructureAckPacket, StructureAdjEntry, StructureDb, StructureLsaPacket, UaAllocator, UaTable,
    V3FloodVerifyResult, V3Header, VerifiedRegistry, WireEpochController, WireEpochMode, WireError,
    CAP16_ADAPTIVE_PROBE, CAP16_END_DX2, CAP16_FAD_SEMANTICS_2, CAP16_MULTI_CONTAINER,
    CAP16_UA_ADVERT, CAP16_V3, LSA_CAP_V3_READY, MAX_STRUCTURE_ADJS, PROTOCOL_VERSION,
    PROTOCOL_VERSION_V3, UA_WITHDRAW_HOLD_S,
};
use veer_probe::lsa::LsaDb;
use zeroize::Zeroizing;

/// The offset a peer's baseline drift slope is measured from, and the slope last derived there.
#[derive(Debug, Clone, Copy)]
struct BaselineSample {
    baseline_ns: i64,
    mono_s: u64,
    peer_epoch: u64,
    slope_ns_per_s: i32,
}

/// A baseline change this large is a path step, however long it took to show.
const BASELINE_STEP_RESET_NS: i128 = 20_000_000;

/// Returns the anchor to keep after observing `baseline_ns`. The slope is a finite difference
/// over at least 5 s, so 1 s ticks do not flatten it to zero. A restarted peer, a change too
/// fast to be oscillator drift, or one of 20 ms or more is a step: it re-anchors with no slope,
/// because receivers would otherwise project the jump forward. The last bound covers an anchor
/// left old while the peer was unreachable, which the rate limit alone would let through.
fn advance_baseline_sample(
    prev: Option<BaselineSample>,
    baseline_ns: i64,
    peer_epoch: u64,
    mono_s: u64,
) -> BaselineSample {
    let mut next = BaselineSample {
        baseline_ns,
        mono_s,
        peer_epoch,
        slope_ns_per_s: 0,
    };
    let Some(prev) = prev.filter(|p| p.peer_epoch == peer_epoch) else {
        return next;
    };
    let dt = mono_s.saturating_sub(prev.mono_s);
    if dt < 5 {
        return prev;
    }
    let delta = i128::from(baseline_ns) - i128::from(prev.baseline_ns);
    if delta.abs() < BASELINE_STEP_RESET_NS {
        let slope = (delta / i128::from(dt)).clamp(i128::from(i32::MIN), i128::from(i32::MAX));
        next.slope_ns_per_s = veer_common::limits::usable_drift_slope(slope as i32);
    }
    next
}

/// Shortest spacing of the CSNPs one healed adjacency gets outside the periodic round.
const CSNP_PULL_FLOOR_S: u64 = 10;

/// Far above any real `uA` state file; a larger file is treated as unreadable.
const UA_STATE_MAX_BYTES: u64 = 128 * 1024;

/// Reads the persisted `uA` bindings. Never fails startup: anything but a readable file is `None`.
fn read_ua_state(path: &Path) -> Option<String> {
    let read = || -> std::io::Result<String> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() || meta.len() > UA_STATE_MAX_BYTES {
            return Err(std::io::Error::other("not a regular file or oversized"));
        }
        std::fs::read_to_string(path)
    };
    match read() {
        Ok(raw) => Some(raw),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("WARN uA state {}: {e}; starting without it", path.display());
            }
            None
        }
    }
}

pub(crate) enum RxDecodeOutcome {
    Ok {
        pkt: Packet,
        is_v3: bool,
        probe_interval_log2: u8,
    },
    StructureLsa(StructureLsaPacket),
    MetricLsa(MetricLsaPacket),
    Csnp(CsnpPacket),
    StructureAck(StructureAckPacket),
    DuplicateV3,
    Rejected,
}

/// Manages local node identity keys, verified mesh registry, per-origin verify rate limiter,
/// dedup-before-verify tracking, E3 wire-epoch state, and Regime A reliable Structure/Metric state.
/// Sliding 64-bit seen-window entry: `(boot_epoch, highest_seq, seen_bitmap, last_seen_raw_ns)`.
type FloodSeenKey = (u8, NodeId, u16);
type FloodSeenWindow = (u64, u32, u64, i64);
type FloodSeenMap = BTreeMap<FloodSeenKey, FloodSeenWindow>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistryReloadResult {
    pub(crate) changed: bool,
    pub(crate) generation: u64,
    pub(crate) newly_revoked: Vec<NodeId>,
    pub(crate) key_rotated: Vec<NodeId>,
}

impl RegistryReloadResult {
    pub(crate) fn purged_nodes(&self) -> Vec<NodeId> {
        let mut out = self.newly_revoked.clone();
        for &nid in &self.key_rotated {
            if !out.contains(&nid) {
                out.push(nid);
            }
        }
        out
    }
}

/// Per-peer 0-byte PQ `veer/v3/pair-mac-pq` key window and classic-latch state (`v0.7.0` PR 6 + Gate W2).
/// Keys exist strictly in RAM and are zeroized on drop.
#[derive(Default)]
struct PeerPqMacState {
    k_pq_cur: Option<Zeroizing<[u8; 32]>>,
    k_pq_cur_peer_epoch: u64,
    k_pq_prev: Option<Zeroizing<[u8; 32]>>,
    k_pq_prev_peer_epoch: u64,
    /// Receive-only candidate key held by `min` while `AwaitingM4` (and retained until next commit or
    /// peer epoch bump so late/lost M4 never drops max's new-key p2p frames, P1-5).
    k_pq_rx_pending: Option<Zeroizing<[u8; 32]>>,
    k_pq_rx_pending_peer_epoch: u64,
    applied_gen: u64,
    last_seen_gen: u64,
    fallback_until_gen: u64,
    classic_latched_off: bool,
}

pub(crate) struct IdentityRuntime {
    pub(crate) mode: IdentityMode,
    pub(crate) wire_epoch_cfg: WireEpochMode,
    pub(crate) my_id: NodeId,
    pub(crate) node_identity: Option<NodeIdentity>,
    pub(crate) registry: Option<VerifiedRegistry>,
    pub(crate) verify_limiter: OriginVerifyLimiter,
    pub(crate) ingress_damper: IngressVerifyDamper,
    pub(crate) counters: IdentityVerifyCounters,
    pub(crate) pair_mac_counters: PairMacCounters,
    pq_pair_mac: BTreeMap<NodeId, PeerPqMacState>,
    last_pq_sync_version: u64,
    pub(crate) epoch_ctl: WireEpochController,
    pub(crate) structure_db: StructureDb,
    pub(crate) ua_alloc: UaAllocator,
    /// `<registry_state_path>.ua`; `None` when identity is off.
    ua_state_path: Option<PathBuf>,
    /// File content read at startup, decoded on the first `sync_ua` so holds share its clock.
    ua_restore: Option<String>,
    pub(crate) stage0_mc_verified: bool,
    pub(crate) stage0_end_dx2_verified: bool,
    pub(crate) local_end_dx2_ready: bool,
    pub(crate) usid_max_containers: u8,
    admin_pk: Option<[u8; 32]>,
    registry_path: String,
    registry_state_path: String,
    active_registry_canonical: Option<Vec<u8>>,
    pub(crate) registry_reloads_ok: u64,
    pub(crate) registry_reloads_rollback_rejected: u64,
    pub(crate) registry_reloads_invalid: u64,
    pub(crate) structure_csnp_requests_total: u64,
    last_targeted_csnp_ns: BTreeMap<NodeId, i64>,
    structure_seq: u32,
    metric_seq: u32,
    p2p_ctl_seq: u32,
    last_structure_tx_s: u64,
    last_metric_tx_s: u64,
    last_csnp_tx_s: u64,
    last_structure_hash: [u8; 32],
    /// Anchor of each peer's baseline drift slope (`P1-4`).
    last_baseline_sample: BTreeMap<NodeId, BaselineSample>,
    /// Peers this node last reported as down; one coming back is owed a CSNP.
    down_peers: std::collections::BTreeSet<NodeId>,
    /// Healed adjacencies not yet sent the CSNP they are owed.
    csnp_owed: std::collections::BTreeSet<NodeId>,
    /// When each adjacency last got a CSNP outside the periodic round.
    csnp_pulled_s: BTreeMap<NodeId, u64>,
    adj_overflow_logged: bool,
    last_sent_metric: BTreeMap<NodeId, (MetricAdjEntry, u64)>,
    /// Per-origin `v3` TX-epoch latch (`P1-1`): rejects forged `v2` frames claiming an active origin
    /// whose `boot_epoch <= v3_seen[origin]` in `Enforce` mode while local epoch is `V3`.
    /// Updated only on frames the peer emits while its own TX epoch is `V3` (never reactive `v0.6`
    /// `StructureAck`).
    v3_seen: BTreeMap<NodeId, u64>,
    /// Highest verified `v3` `boot_epoch` seen from each active peer across ALL verified `v3`
    /// frames (including `StructureAck`), used to trigger `on_peer_boot_epoch_change` for PQ
    /// pair-MAC unlatching on peer restart.
    peer_verified_epoch: BTreeMap<NodeId, u64>,
    /// Monotonic `rx_ns` timestamp when local TX epoch last entered `V3` (10 s upgrade grace).
    v3_entered_at_ns: Option<i64>,
    /// Per-origin first-seen timestamp of unlatched `v2` `EdgeLsa` frames carrying
    /// `LSA_CAP_V3_READY` from active non-legacy peers (e.g. `v0.6.0` peers counting down their
    /// `3 * lsa_ttl_s` E3 hold while this `v0.7.0` Enforce node started on `V3`). Bounded by the
    /// active registry node count and cleared only when a verified `v3` frame advances `v3_seen`.
    v06_hold_grace: BTreeMap<NodeId, i64>,
    /// Maximum silent-reject duration (`hold_s + 10 s`) for unlatched `v0.6.0` `v2` `EdgeLsa`s.
    v06_hold_grace_ns: i64,
    /// Peers currently speaking `veer/v2` probes while local TX epoch is `V3`; receive `v2` p2p
    /// probes until they send a verified `v3` frame so rejoining `v0.5` nodes never deadlock on
    /// `v3` probes before originating their `v2` `EdgeLsa`.
    v2_probe_peers: std::collections::BTreeSet<NodeId>,
    /// Per-peer CSNP replay high-water mark `(boot_epoch, seq)` (`P2-2`).
    csnp_hw: BTreeMap<NodeId, (u64, u32)>,
    /// 64-bit sliding seen-window `(boot_epoch, highest_seq, seen_bitmap, last_seen_raw_ns)` per
    /// `(msg_type, origin, subkey)` so out-of-order multi-packet `EdgeTransport`/`EdgeAttr` floods
    /// are never dropped (`P1-8`) and stale entries evict cleanly (`P2-1`).
    v3_flood_seen: FloodSeenMap,
}

/// Checks whether `(boot_epoch, seq)` was already seen in a 64-bit sliding window `(ep, hi, bm)`.
#[inline]
fn window_would_reject(entry: Option<&FloodSeenWindow>, boot_epoch: u64, seq: u32) -> bool {
    let Some(&(ep, hi, bm, _)) = entry else {
        return false;
    };
    if boot_epoch < ep {
        return true;
    }
    if boot_epoch > ep {
        return false;
    }
    if seq > hi {
        return false;
    }
    let delta = hi - seq;
    if delta >= 64 {
        true
    } else {
        (bm & (1u64 << delta)) != 0
    }
}

/// Records `(boot_epoch, seq)` into a bounded, age-evicting 64-bit sliding window map (`P1-8`/`P2-1`).
fn window_record(
    map: &mut FloodSeenMap,
    key: FloodSeenKey,
    boot_epoch: u64,
    seq: u32,
    now_raw_ns: i64,
) {
    if !map.contains_key(&key) && map.len() >= 8192 {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, &(_, _, _, ts))| ts)
            .map(|(&k, _)| k)
        {
            map.remove(&oldest);
        }
    }
    match map.get_mut(&key) {
        Some((ep, hi, bm, ts)) => {
            *ts = now_raw_ns;
            if boot_epoch > *ep {
                *ep = boot_epoch;
                *hi = seq;
                *bm = 1u64;
            } else if boot_epoch == *ep {
                if seq > *hi {
                    let shift = seq - *hi;
                    *bm = if shift >= 64 {
                        1u64
                    } else {
                        (*bm << shift) | 1u64
                    };
                    *hi = seq;
                } else {
                    let delta = *hi - seq;
                    if delta < 64 {
                        *bm |= 1u64 << delta;
                    }
                }
            }
        }
        None => {
            map.insert(key, (boot_epoch, seq, 1u64, now_raw_ns));
        }
    }
}

/// Returns whether a point-to-point frame names an endpoint other than its direct ingress peer and
/// this node. This runs before authentication-derived state is retained, so a valid cluster PSK
/// cannot make a neighbor appear to speak for a different node or destination.
#[inline]
fn p2p_endpoint_mismatch(data: &[u8], from_peer: NodeId, local_id: NodeId) -> bool {
    let Some(first) = data.first().copied() else {
        return false;
    };
    let Some(((src_start, src_end), (dst_start, dst_end))) = (if first == PROTOCOL_VERSION_V3 {
        let Some(msg_type) = data.get(2).and_then(|&v| MsgType::from_u8_v3(v)) else {
            return false;
        };
        if veer_common::is_v3_flooded_type(msg_type) {
            None
        } else {
            let dst_start = match msg_type {
                MsgType::Probe | MsgType::MtuProbe => 32 + 4,
                MsgType::Csnp | MsgType::StructureAck => 32,
                _ => return false,
            };
            Some(((4, 6), (dst_start, dst_start + 2)))
        }
    } else if first >> 4 == PROTOCOL_VERSION
        && matches!(
            MsgType::from_u8_v3(first & 0x0f),
            Some(MsgType::Probe | MsgType::MtuProbe)
        )
    {
        Some(((2, 4), (4, 6)))
    } else {
        None
    }) else {
        return false;
    };
    let read_node = |start: usize, end: usize| {
        data.get(start..end)
            .and_then(|bytes| NodeId::new(u16::from_be_bytes([bytes[0], bytes[1]])).ok())
    };
    match (read_node(src_start, src_end), read_node(dst_start, dst_end)) {
        (Some(src), Some(dst)) => src != from_peer || dst != local_id,
        _ => true,
    }
}

impl IdentityRuntime {
    pub(crate) fn disabled(my_id: NodeId) -> Self {
        Self {
            mode: IdentityMode::Off,
            wire_epoch_cfg: WireEpochMode::V2,
            my_id,
            node_identity: None,
            registry: None,
            verify_limiter: OriginVerifyLimiter::default(),
            ingress_damper: IngressVerifyDamper::default(),
            counters: IdentityVerifyCounters::default(),
            pair_mac_counters: PairMacCounters::default(),
            pq_pair_mac: BTreeMap::new(),
            last_pq_sync_version: u64::MAX,
            epoch_ctl: WireEpochController::default(),
            structure_db: StructureDb::new(300, 256),
            ua_alloc: UaAllocator::default(),
            ua_state_path: None,
            ua_restore: None,
            stage0_mc_verified: stage0_multi_container_verified_for_kernel(
                &running_kernel_release(),
            ),
            stage0_end_dx2_verified: stage0_end_dx2_verified_for_kernel(&running_kernel_release()),
            local_end_dx2_ready: false,
            usid_max_containers: 2,
            admin_pk: None,
            registry_path: String::new(),
            registry_state_path: String::new(),
            active_registry_canonical: None,
            registry_reloads_ok: 0,
            registry_reloads_rollback_rejected: 0,
            registry_reloads_invalid: 0,
            structure_csnp_requests_total: 0,
            last_targeted_csnp_ns: BTreeMap::new(),
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            down_peers: std::collections::BTreeSet::new(),
            csnp_owed: std::collections::BTreeSet::new(),
            csnp_pulled_s: BTreeMap::new(),
            adj_overflow_logged: false,
            last_sent_metric: BTreeMap::new(),
            v3_seen: BTreeMap::new(),
            peer_verified_epoch: BTreeMap::new(),
            v3_entered_at_ns: None,
            v06_hold_grace: BTreeMap::new(),
            v06_hold_grace_ns: 40_000_000_000,
            v2_probe_peers: std::collections::BTreeSet::new(),
            csnp_hw: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        }
    }

    pub(crate) fn load_from_config(cfg: &AgentConfig) -> Result<Self, String> {
        let ic = &cfg.identity;
        if ic.mode == IdentityMode::Off {
            let mut rt = Self::disabled(cfg.probe.node_id);
            rt.usid_max_containers = cfg.usid_max_containers;
            return Ok(rt);
        }
        let admin_pk = parse_hex_32(&ic.mesh_admin_pk)?;
        let node_id = NodeIdentity::load_seed_file(Path::new(&ic.node_key_path))?;
        let state_path = Path::new(&ic.registry_state_path);
        let persisted = read_persisted_registry_state(state_path)?;
        let mesh_reg = MeshRegistry::from_file(Path::new(&ic.registry_path))?;
        let verified = VerifiedRegistry::build(&mesh_reg, &admin_pk, cfg.probe.node_id, &node_id)?;
        let canonical = mesh_reg.canonical_bytes()?;
        let canonical_hash = *blake3::hash(&canonical).as_bytes();
        if let Some(st) = persisted {
            if mesh_reg.generation < st.generation {
                return Err(format!(
                    "registry generation {} is older than persisted anti-rollback floor {} at {} (see docs/runbook.md for recovery)",
                    mesh_reg.generation, st.generation, ic.registry_state_path
                ));
            }
            if mesh_reg.generation == st.generation {
                if let Some(prev_hash) = st.canonical_hash {
                    if prev_hash != canonical_hash {
                        return Err(format!(
                            "registry generation {} matches persisted floor at {} but canonical content differs (bump generation)",
                            mesh_reg.generation, ic.registry_state_path
                        ));
                    }
                }
            }
        }
        if persisted
            .is_none_or(|st| mesh_reg.generation > st.generation || st.canonical_hash.is_none())
        {
            write_persisted_registry_state_atomic(
                state_path,
                mesh_reg.generation,
                Some(&canonical_hash),
            )?;
        }
        let hold_s = cfg.probe.lsa_ttl_s.saturating_mul(3).max(1);
        let max_orig = cfg
            .probe
            .max_nodes
            .map(usize::from)
            .unwrap_or(256)
            .clamp(2, 1024);
        let struct_ttl = cfg.structure_refresh_s.saturating_mul(3).max(90);
        // Without a `legacy-v2` node no origin may flood on veer/v2, so an Enforce node has nothing to
        // negotiate. Starting on v2 would leave a window after every restart in which any PSK holder
        // could forge v2 LSAs and keep this node there.
        let v3_only = ic.mode == IdentityMode::Enforce
            && ic.wire_epoch == WireEpochMode::Auto
            && !verified.any_active_with_role("legacy-v2");
        if v3_only {
            eprintln!(
                "IDENTITY enforce: registry has no legacy-v2 node, starting on veer/v3; veer/v2 floods are ignored"
            );
        }
        let ua_state_path = PathBuf::from(format!("{}.ua", ic.registry_state_path));
        let ua_restore = read_ua_state(&ua_state_path);
        Ok(Self {
            mode: ic.mode,
            wire_epoch_cfg: ic.wire_epoch,
            my_id: cfg.probe.node_id,
            node_identity: Some(node_id),
            registry: Some(verified),
            verify_limiter: OriginVerifyLimiter::default(),
            ingress_damper: IngressVerifyDamper::default(),
            counters: IdentityVerifyCounters::default(),
            pair_mac_counters: PairMacCounters::default(),
            pq_pair_mac: BTreeMap::new(),
            last_pq_sync_version: u64::MAX,
            epoch_ctl: if v3_only {
                WireEpochController::starting_in_v3(hold_s)
            } else {
                WireEpochController::new(hold_s)
            },
            structure_db: StructureDb::new(struct_ttl, max_orig),
            ua_alloc: UaAllocator::default(),
            ua_state_path: Some(ua_state_path),
            ua_restore,
            stage0_mc_verified: stage0_multi_container_verified_for_kernel(
                &running_kernel_release(),
            ),
            stage0_end_dx2_verified: stage0_end_dx2_verified_for_kernel(&running_kernel_release()),
            local_end_dx2_ready: false,
            usid_max_containers: cfg.usid_max_containers,
            admin_pk: Some(admin_pk),
            registry_path: ic.registry_path.clone(),
            registry_state_path: ic.registry_state_path.clone(),
            active_registry_canonical: Some(canonical),
            registry_reloads_ok: 0,
            registry_reloads_rollback_rejected: 0,
            registry_reloads_invalid: 0,
            structure_csnp_requests_total: 0,
            last_targeted_csnp_ns: BTreeMap::new(),
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            down_peers: std::collections::BTreeSet::new(),
            csnp_owed: std::collections::BTreeSet::new(),
            csnp_pulled_s: BTreeMap::new(),
            adj_overflow_logged: false,
            last_sent_metric: BTreeMap::new(),
            v3_seen: BTreeMap::new(),
            peer_verified_epoch: BTreeMap::new(),
            // The upgrade grace exists for peers that upgrade a moment later; a v3 start has none.
            v3_entered_at_ns: v3_only.then_some(i64::MIN),
            v06_hold_grace: BTreeMap::new(),
            v06_hold_grace_ns: (hold_s.saturating_add(10) as i64).saturating_mul(1_000_000_000),
            v2_probe_peers: std::collections::BTreeSet::new(),
            csnp_hw: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        })
    }

    /// Non-revoked nodes of the verified registry; `None` when identity mode is off.
    pub(crate) fn active_registry_nodes(&self) -> Option<std::collections::BTreeSet<NodeId>> {
        self.registry.as_ref().map(|r| {
            r.iter_nodes()
                .filter(|(_, e)| !e.revoked)
                .map(|(&n, _)| n)
                .collect()
        })
    }

    /// Active verified registry generation (`0` when identity mode is off, `W5 #6`).
    #[inline]
    pub(crate) fn registry_generation(&self) -> u64 {
        self.registry.as_ref().map_or(0, |r| r.generation)
    }

    /// Live `SIGHUP` hot-reload of `identity.registry_path` with monotonic anti-rollback persistence
    /// and immediate state purging for newly revoked/removed nodes (`W5 #6`).
    pub(crate) fn reload_registry(&mut self) -> Result<RegistryReloadResult, String> {
        if self.mode == IdentityMode::Off {
            return Ok(RegistryReloadResult {
                changed: false,
                generation: 0,
                newly_revoked: Vec::new(),
                key_rotated: Vec::new(),
            });
        }
        let (Some(admin_pk), Some(my_id_obj), Some(active_reg)) = (
            self.admin_pk,
            self.node_identity.as_ref(),
            self.registry.as_ref(),
        ) else {
            self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
            return Err("identity runtime not initialized".to_string());
        };
        let mesh_reg = match MeshRegistry::from_file(Path::new(&self.registry_path)) {
            Ok(r) => r,
            Err(e) => {
                self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
                return Err(e);
            }
        };
        let new_verified = match VerifiedRegistry::build_reusing(
            &mesh_reg,
            &admin_pk,
            self.my_id,
            my_id_obj,
            Some(active_reg),
        ) {
            Ok(v) => v,
            Err(e) => {
                self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
                return Err(e);
            }
        };
        let new_canonical = match mesh_reg.canonical_bytes() {
            Ok(c) => c,
            Err(e) => {
                self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
                return Err(e);
            }
        };
        let active_gen = active_reg.generation;
        let state_path = Path::new(&self.registry_state_path);
        let persisted_gen = match read_persisted_registry_state(state_path) {
            Ok(st) => st.map(|s| s.generation),
            Err(e) => {
                self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
                return Err(e);
            }
        };
        if mesh_reg.generation < active_gen
            || persisted_gen.is_some_and(|floor| mesh_reg.generation < floor)
        {
            self.registry_reloads_rollback_rejected =
                self.registry_reloads_rollback_rejected.saturating_add(1);
            return Err(format!(
                "registry rollback rejected: candidate generation {} < active {} / persisted {:?}",
                mesh_reg.generation, active_gen, persisted_gen
            ));
        }
        if mesh_reg.generation == active_gen {
            if self.active_registry_canonical.as_deref() == Some(new_canonical.as_slice()) {
                self.registry_reloads_ok = self.registry_reloads_ok.saturating_add(1);
                return Ok(RegistryReloadResult {
                    changed: false,
                    generation: active_gen,
                    newly_revoked: Vec::new(),
                    key_rotated: Vec::new(),
                });
            }
            self.registry_reloads_rollback_rejected =
                self.registry_reloads_rollback_rejected.saturating_add(1);
            return Err(format!(
                "registry generation {} unchanged with differing canonical content (bump generation)",
                mesh_reg.generation
            ));
        }

        let new_hash = *blake3::hash(&new_canonical).as_bytes();
        // Persist generation floor + canonical hash atomically BEFORE swapping live registry state.
        if let Err(e) =
            write_persisted_registry_state_atomic(state_path, mesh_reg.generation, Some(&new_hash))
        {
            self.registry_reloads_invalid = self.registry_reloads_invalid.saturating_add(1);
            return Err(e);
        }

        let mut newly_revoked = Vec::new();
        let mut key_rotated = Vec::new();
        for (&nid, old_entry) in active_reg.iter_nodes() {
            if nid == self.my_id {
                continue;
            }
            match new_verified.lookup(nid) {
                veer_common::RegistryLookup::Revoked | veer_common::RegistryLookup::Unknown => {
                    if !old_entry.revoked {
                        newly_revoked.push(nid);
                    }
                }
                veer_common::RegistryLookup::Active(new_entry) => {
                    if old_entry.ed25519_pk != new_entry.ed25519_pk {
                        key_rotated.push(nid);
                    }
                }
            }
        }
        // Gate W1 P1-5: purge replay/LSDB state for BOTH revoked AND key-rotated nodes so a
        // compromised old key that flooded boot_epoch=u64::MAX cannot lock out its replacement key.
        let mut purge_set: Vec<NodeId> = newly_revoked.clone();
        for &nid in &key_rotated {
            if !purge_set.contains(&nid) {
                purge_set.push(nid);
            }
        }
        for (&nid, entry) in new_verified.iter_nodes() {
            if entry.revoked && !purge_set.contains(&nid) {
                purge_set.push(nid);
            }
        }
        for nid in &purge_set {
            self.structure_db.purge_origin(*nid);
            self.verify_limiter.purge_origin(*nid);
            self.ingress_damper.purge_peer(*nid);
            self.v3_seen.remove(nid);
            self.peer_verified_epoch.remove(nid);
            self.v06_hold_grace.remove(nid);
            self.v2_probe_peers.remove(nid);
            self.csnp_hw.remove(nid);
            self.last_targeted_csnp_ns.remove(nid);
            self.v3_flood_seen.retain(|&(_, o, _), _| o != *nid);
            self.pq_pair_mac.remove(nid);
        }
        let new_gen = new_verified.generation;
        self.registry = Some(new_verified);
        self.active_registry_canonical = Some(new_canonical);
        self.registry_reloads_ok = self.registry_reloads_ok.saturating_add(1);
        Ok(RegistryReloadResult {
            changed: true,
            generation: new_gen,
            newly_revoked,
            key_rotated,
        })
    }

    /// Periodic maintenance: expires stale `StructureDb` entries and sweeps `v3_flood_seen`
    /// entries older than 300 s (`P2-1`) plus stale targeted CSNP rate-limit entries (`W5 #2`).
    pub(crate) fn expire(&mut self, now_raw_ns: i64) {
        self.structure_db.expire(now_raw_ns);
        let max_age_ns: i64 = 300_000_000_000;
        self.v3_flood_seen
            .retain(|_, &mut (_, _, _, ts)| now_raw_ns.saturating_sub(ts) <= max_age_ns);
        self.last_targeted_csnp_ns
            .retain(|_, &mut ts| now_raw_ns.saturating_sub(ts) <= 60_000_000_000);
    }

    /// Replay check for peer CSNPs (`P2-2`): returns `true` iff strictly newer than `csnp_hw[src]`.
    pub(crate) fn accept_csnp_seq(&mut self, src: NodeId, boot_epoch: u64, seq: u32) -> bool {
        let ver = (boot_epoch, seq);
        if self.csnp_hw.get(&src).is_some_and(|&prev| ver <= prev) {
            return false;
        }
        if self.csnp_hw.len() < 2048 || self.csnp_hw.contains_key(&src) {
            self.csnp_hw.insert(src, ver);
        }
        true
    }

    #[inline]
    pub(crate) fn is_v3_ready(&self) -> bool {
        self.mode != IdentityMode::Off
            && self.wire_epoch_cfg == WireEpochMode::Auto
            && self.node_identity.is_some()
            && self.registry.is_some()
    }

    #[inline]
    pub(crate) fn active_epoch(&self) -> ActiveWireEpoch {
        self.epoch_ctl.active()
    }

    /// Makes the next tick re-originate StructureLsa and MetricLsa instead of waiting for the refresh:
    /// a peer restarted without them, or dropped them because our boot epoch was too low.
    pub(crate) fn reoriginate_on_next_tick(&mut self) {
        self.last_structure_tx_s = 0;
        self.last_metric_tx_s = 0;
    }

    /// Returns the v2 `EdgeLsa` capability byte (`buf[7]`) augmented with `LSA_CAP_V3_READY`
    /// when local identity & registry are ready for E3 upgrade.
    #[inline]
    pub(crate) fn effective_lsa_caps(&self, base_caps: u8) -> u8 {
        if self.is_v3_ready() {
            base_caps | LSA_CAP_V3_READY
        } else {
            base_caps
        }
    }

    /// Updates whether local egress `End.DX2` routes are installed, verified, and authorized
    /// for `CAP16_END_DX2` (bit 6) advertisement.
    #[inline]
    pub(crate) fn set_local_end_dx2_ready(&mut self, ready: bool) {
        self.local_end_dx2_ready = ready;
    }

    /// Returns the frozen 16-bit `caps16` for v3 frames (`A4`, `A6`, `A7`, Wave 4 PR 10 `CAP16_END_DX2`).
    #[inline]
    pub(crate) fn local_caps16(&self, base_caps: u8) -> u16 {
        let mut c = base_caps as u16;
        if self.is_v3_ready() {
            c |= CAP16_V3 | CAP16_UA_ADVERT | CAP16_ADAPTIVE_PROBE | CAP16_FAD_SEMANTICS_2;
            if self.usid_max_containers >= 2 && self.stage0_mc_verified {
                c |= CAP16_MULTI_CONTAINER;
            }
            if self.local_end_dx2_ready && self.stage0_end_dx2_verified {
                c |= CAP16_END_DX2;
            }
        }
        c
    }

    /// Returns `true` iff active wire epoch is `V3` and `node` ITSELF advertises all bits in
    /// `cap_mask` in live `StructureDb` (or locally if `node == self.my_id`).
    /// Does NOT require the local node to advertise `cap_mask` when querying a remote peer
    /// (Gate W4 P1-4 / P2-13: Simulate mode and local DX2 loss never mask remote `CAP16_END_DX2`).
    pub(crate) fn node_supports_caps16(&self, node: NodeId, base_caps: u8, cap_mask: u16) -> bool {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return false;
        }
        if node == self.my_id {
            return (self.local_caps16(base_caps) & cap_mask) == cap_mask;
        }
        self.structure_db
            .get(node)
            .is_some_and(|st| (st.packet.caps16 & cap_mask) == cap_mask)
    }

    /// Returns `true` iff active wire epoch is `V3` and every node in `nodes` (including local)
    /// advertises all bits in `cap_mask` via live `StructureLsa`s (`A4`/`A6`).
    pub(crate) fn all_nodes_support_caps16(
        &self,
        nodes: &[NodeId],
        base_caps: u8,
        cap_mask: u16,
    ) -> bool {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return false;
        }
        self.structure_db.all_nodes_advertise_caps16(
            nodes,
            self.my_id,
            self.local_caps16(base_caps),
            cap_mask,
        )
    }

    /// Syncs the sticky `uA` bindings, restoring them first and persisting any change. A bad or
    /// unwritable state file only loses persistence; it never blocks allocation or advertisement.
    fn sync_ua(&mut self, peers: &[NodeId], mono_s: u64) {
        let unix_s = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        };
        if let Some(raw) = self.ua_restore.take() {
            match UaAllocator::decode_state(&raw, self.my_id, UA_WITHDRAW_HOLD_S, mono_s, unix_s())
            {
                Ok(alloc) => self.ua_alloc = alloc,
                Err(e) => eprintln!("WARN uA state ignored: {e}"),
            }
        }
        self.ua_alloc.sync_peers(peers, mono_s);
        // A failed write is not retried until the next binding change.
        if self.ua_alloc.take_dirty() {
            if let Some(path) = &self.ua_state_path {
                let body = self.ua_alloc.encode_state(self.my_id, mono_s, unix_s());
                if let Err(e) = write_state_file_atomic(path, &body) {
                    eprintln!("WARN uA state not persisted: {e}");
                }
            }
        }
    }

    /// Builds the verified `(origin, peer) -> uA` lookup table from `structure_db` plus local
    /// sticky `UaAllocator` bindings (Wave 5 PR 11).
    pub(crate) fn build_ua_table(&mut self, cfg: &AgentConfig, mono_s: u64) -> UaTable {
        let peers: Vec<NodeId> = cfg
            .probe
            .adjacencies
            .iter()
            .take(64)
            .map(|a| a.peer_id)
            .collect();
        self.sync_ua(&peers, mono_s);
        UaTable::from_structure_db(&self.structure_db, self.my_id, self.ua_alloc.active_map())
    }

    /// Builds a signed `veer/v3` `StructureLsa` (`MsgType 10`, `A3`/`A7`) when structural state
    /// (adjacencies, uA slots, caps16, attr_gen16, MTU and its verification, capacity) changed or
    /// `cfg.structure_refresh_s` elapsed. Link state and per-transport state are left out: no
    /// receiver reads them from this frame, and they would turn every flap into a signed flood. Stores local copy in `structure_db` for CSNP repair.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_build_structure_lsa(
        &mut self,
        cfg: &AgentConfig,
        local_entries: &[EdgeLsaEntry],
        attr_gen16: u16,
        ttl: u8,
        boot_epoch: u64,
        base_caps: u8,
        mono_s: u64,
        now_raw_ns: i64,
    ) -> Option<(StructureLsaPacket, Vec<u8>)> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return None;
        }
        // A link that just healed may hide LSAs missed while it was down. Those repairs come
        // from CSNP, so that peer is owed one now instead of at the end of the period.
        let down_mask = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
        for e in local_entries {
            if (e.flags & down_mask) != 0 {
                self.down_peers.insert(e.peer_id);
                self.csnp_owed.remove(&e.peer_id);
            } else if self.down_peers.remove(&e.peer_id) {
                self.csnp_owed.insert(e.peer_id);
            }
        }
        if cfg.probe.adjacencies.len() > MAX_STRUCTURE_ADJS && !self.adj_overflow_logged {
            self.adj_overflow_logged = true;
            eprintln!(
                "WARN StructureLsa carries only the first {MAX_STRUCTURE_ADJS} of {} adjacencies",
                cfg.probe.adjacencies.len()
            );
        }
        let peers: Vec<NodeId> = cfg
            .probe
            .adjacencies
            .iter()
            .take(MAX_STRUCTURE_ADJS)
            .map(|a| a.peer_id)
            .collect();
        self.sync_ua(&peers, mono_s);
        let id = self.node_identity.as_ref()?;
        let caps16 = self.local_caps16(base_caps);
        let mut entries = Vec::with_capacity(cfg.probe.adjacencies.len().min(MAX_STRUCTURE_ADJS));
        for adj in cfg.probe.adjacencies.iter().take(MAX_STRUCTURE_ADJS) {
            let lsa_e = local_entries.iter().find(|e| e.peer_id == adj.peer_id);
            let flags = lsa_e.map_or(0, |e| (e.flags & veer_common::LSA_FLAG_MTU_VERIFIED) as u8);
            let eff_mtu = lsa_e.map(|e| e.effective_mtu).unwrap_or(adj.configured_mtu);
            let cap_x10 = lsa_e
                .map(|e| u32::from(e.capacity_mbps_x10))
                .unwrap_or((adj.capacity_mbps * 10.0).round() as u32);
            let ua_sid = self
                .ua_alloc
                .slot_for(adj.peer_id)
                .unwrap_or_else(|| default_ua_sid(adj.peer_id));
            entries.push(StructureAdjEntry {
                peer_id: adj.peer_id,
                ua_sid,
                flags,
                effective_mtu: eff_mtu,
                capacity_mbps_x10: cap_x10,
                transports: Vec::new(),
            });
        }
        let mut h = blake3::Hasher::new();
        h.update(&caps16.to_be_bytes());
        h.update(&attr_gen16.to_be_bytes());
        for e in &entries {
            h.update(&e.peer_id.get().to_be_bytes());
            h.update(&e.ua_sid.to_be_bytes());
            h.update(&[e.flags]);
            h.update(&e.effective_mtu.to_be_bytes());
            h.update(&e.capacity_mbps_x10.to_be_bytes());
        }
        let digest = *h.finalize().as_bytes();
        let due_refresh = self.last_structure_tx_s == 0
            || mono_s.saturating_sub(self.last_structure_tx_s) >= cfg.structure_refresh_s;
        if !due_refresh && digest == self.last_structure_hash {
            return None;
        }
        self.structure_seq = self.structure_seq.wrapping_add(1).max(1);
        let pkt = StructureLsaPacket {
            origin: self.my_id,
            ttl,
            boot_epoch,
            seq: self.structure_seq,
            caps16,
            attr_gen16,
            refresh_hint_30s: encode_structure_refresh_hint(cfg.structure_refresh_s),
            entries,
        };
        let wire = encode_v3_structure_lsa(&pkt, id).ok()?;
        self.last_structure_tx_s = mono_s;
        self.last_structure_hash = digest;
        self.structure_db
            .accept(pkt.clone(), wire.clone(), now_raw_ns);
        Some((pkt, wire))
    }

    /// Builds signed `veer/v3` `MetricLsa` fragment(s) (`MsgType 11`, `A2`) with linear baseline
    /// drift slope (`baseline_slope_ns_per_s`). Re-advertises only when `|actual - predicted|`
    /// reaches the significance threshold, link/loss state shifts, or `cfg.metric_refresh_s` elapses.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_build_metric_lsa(
        &mut self,
        cfg: &AgentConfig,
        local_entries: &[EdgeLsaEntry],
        ttl: u8,
        boot_epoch: u64,
        lsa_seq: &mut u64,
        base_caps: u8,
        mono_s: u64,
        now_ms: u64,
        lsa_limiter: &mut veer_common::OriginationLimiter,
        force_delta: bool,
    ) -> Vec<Vec<u8>> {
        if self.active_epoch() != ActiveWireEpoch::V3 || local_entries.is_empty() {
            return Vec::new();
        }
        let Some(id) = self.node_identity.as_ref() else {
            return Vec::new();
        };
        let caps16 = self.local_caps16(base_caps);
        let due_refresh = self.last_metric_tx_s == 0
            || mono_s.saturating_sub(self.last_metric_tx_s) >= cfg.metric_refresh_s;
        let mut flag_changed = false;
        let mut delta_changed = force_delta;
        let mut entries = Vec::with_capacity(local_entries.len());
        for e in local_entries {
            let sample = advance_baseline_sample(
                self.last_baseline_sample.get(&e.peer_id).copied(),
                e.baseline_offset_ns,
                e.peer_epoch,
                mono_s,
            );
            self.last_baseline_sample.insert(e.peer_id, sample);
            let m = MetricAdjEntry {
                peer_id: e.peer_id,
                flags: e.flags as u8,
                peer_epoch: e.peer_epoch,
                raw_offset_ns: e.raw_offset_ns,
                baseline_offset_ns: e.baseline_offset_ns,
                baseline_slope_ns_per_s: sample.slope_ns_per_s,
                p95_offset_ns: e.p95_offset_ns,
                jitter_us: e.jitter_us,
                loss_long_ppm: e.loss_long_ppm,
                loss_short_ppm: e.loss_short_ppm,
                residual_mbps_x10: u32::from(e.residual_mbps_x10),
                indep_rtt_us: e.indep_rtt_us,
            };
            if !due_refresh {
                match self.last_sent_metric.get(&e.peer_id) {
                    None => flag_changed = true,
                    Some(&(prev, sent_s)) => {
                        let dt = mono_s.saturating_sub(sent_s) as i64;
                        if prev.flags != m.flags {
                            flag_changed = true;
                        } else if !delta_changed
                            && (prev.exceeds_metric_significance(&m, dt)
                                || prev.exceeds_aux_metric_significance(&m)
                                || (m.loss_short_ppm as i64 - prev.loss_short_ppm as i64).abs()
                                    >= veer_common::limits::LOSS_SHORT_DELTA_PPM as i64
                                || (m.loss_long_ppm as i64 - prev.loss_long_ppm as i64).abs()
                                    >= veer_common::limits::LOSS_LONG_DELTA_PPM as i64)
                        {
                            delta_changed = true;
                        }
                    }
                }
            }
            entries.push(m);
        }
        let trig = if flag_changed {
            veer_common::OriginationTrigger::Exempt
        } else if due_refresh {
            veer_common::OriginationTrigger::Refresh
        } else if delta_changed {
            veer_common::OriginationTrigger::Delta
        } else {
            return Vec::new();
        };
        if !lsa_limiter.poll(now_ms, trig).should_send() {
            return Vec::new();
        }
        *lsa_seq = lsa_seq.saturating_add(1).max(1);
        self.metric_seq = (*lsa_seq as u32).max(1);
        let chunks: Vec<&[MetricAdjEntry]> = entries.chunks(veer_common::MAX_METRIC_ADJS).collect();
        let frag_cnt = if chunks.len() <= 1 {
            0u8
        } else {
            chunks.len().min(15) as u8
        };
        let mut wires = Vec::with_capacity(chunks.len());
        for (idx, ch) in chunks.iter().take(15).enumerate() {
            let pkt = MetricLsaPacket {
                origin: self.my_id,
                ttl,
                boot_epoch,
                seq: self.metric_seq,
                caps16,
                frag_idx: if frag_cnt == 0 { 0 } else { idx as u8 },
                frag_cnt,
                refresh_hint_2s: encode_metric_refresh_hint(cfg.metric_refresh_s),
                entries: ch.to_vec(),
            };
            if let Ok(wire) = encode_v3_metric_lsa(&pkt, caps16, id) {
                wires.push(wire);
            }
        }
        if !wires.is_empty() {
            self.last_metric_tx_s = mono_s;
            for m in entries {
                self.last_sent_metric.insert(m.peer_id, (m, mono_s));
            }
        }
        wires
    }

    /// Anchors the metric significance state to an urgent v3 EdgeLsa.  Urgent EdgeLsa frames are
    /// deliberately exempt from the normal MetricLsa limiter, so they must still advance the
    /// metric anchor or a quick recovery can look unchanged and remain stale remotely.
    pub(crate) fn record_exempt_metric_anchor(&mut self, entries: &[EdgeLsaEntry], mono_s: u64) {
        for e in entries {
            // A slope measured against another incarnation of the peer says nothing about this one.
            let slope = self
                .last_baseline_sample
                .get(&e.peer_id)
                .filter(|s| s.peer_epoch == e.peer_epoch)
                .map(|s| s.slope_ns_per_s)
                .unwrap_or(0);
            self.last_baseline_sample.insert(
                e.peer_id,
                BaselineSample {
                    baseline_ns: e.baseline_offset_ns,
                    mono_s,
                    peer_epoch: e.peer_epoch,
                    slope_ns_per_s: slope,
                },
            );
            let metric = MetricAdjEntry {
                peer_id: e.peer_id,
                flags: e.flags as u8,
                peer_epoch: e.peer_epoch,
                raw_offset_ns: e.raw_offset_ns,
                baseline_offset_ns: e.baseline_offset_ns,
                baseline_slope_ns_per_s: slope,
                p95_offset_ns: e.p95_offset_ns,
                jitter_us: e.jitter_us,
                loss_long_ppm: e.loss_long_ppm,
                loss_short_ppm: e.loss_short_ppm,
                residual_mbps_x10: u32::from(e.residual_mbps_x10),
                indep_rtt_us: e.indep_rtt_us,
            };
            self.last_sent_metric.insert(e.peer_id, (metric, mono_s));
        }
    }

    /// Synchronizes per-peer `veer/v3/pair-mac-pq` keys from `PqkRuntime` PRIMARY transport state
    /// (`v0.7.0` Wave 2 PR 6 + Gate W2 P1-4/P1-5/P2-19). O(1) no-copy fast path when unchanged.
    pub(crate) fn sync_pq_pair_mac(&mut self, pqk: &crate::pqk::PqkRuntime, now_raw_ns: i64) {
        if self.registry.is_none() {
            return;
        }
        let ver = pqk.pair_mac_sync_version();
        if ver == self.last_pq_sync_version {
            return;
        }
        self.last_pq_sync_version = ver;
        for snap in pqk.primary_pair_mac_states() {
            self.sync_pq_peer_full(
                snap.peer_id,
                snap.commit_gen,
                snap.s_e_cur.as_deref(),
                snap.s_e_cur_peer_epoch,
                snap.s_e_prev.as_deref(),
                snap.s_e_prev_peer_epoch,
                snap.s_e_rx_pending.as_deref(),
                snap.s_e_rx_pending_peer_epoch,
                snap.degraded_zero,
                now_raw_ns,
            );
        }
    }

    /// Updates a single peer's `veer/v3/pair-mac-pq` key window from PRIMARY `veer-pqk/1` state.
    #[cfg(test)]
    pub(crate) fn sync_pq_peer(
        &mut self,
        peer_id: NodeId,
        commit_gen: u64,
        s_e_cur: Option<&[u8; 32]>,
        s_e_prev: Option<&[u8; 32]>,
        degraded_zero: bool,
    ) {
        let ep = self.v3_seen.get(&peer_id).copied().unwrap_or(0);
        self.sync_pq_peer_full(
            peer_id,
            commit_gen,
            s_e_cur,
            ep,
            s_e_prev,
            ep,
            None,
            0,
            degraded_zero,
            0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_pq_peer_full(
        &mut self,
        peer_id: NodeId,
        commit_gen: u64,
        s_e_cur: Option<&[u8; 32]>,
        s_e_cur_peer_epoch: u64,
        s_e_prev: Option<&[u8; 32]>,
        s_e_prev_peer_epoch: u64,
        s_e_rx_pending: Option<&[u8; 32]>,
        s_e_rx_pending_peer_epoch: u64,
        degraded_zero: bool,
        _now_raw_ns: i64,
    ) {
        let Some(classic_key) = self.registry.as_ref().and_then(|r| r.pair_mac_key(peer_id)) else {
            self.pq_pair_mac.remove(&peer_id);
            return;
        };
        let st = self.pq_pair_mac.entry(peer_id).or_default();
        st.last_seen_gen = commit_gen;

        // Update receive-only pending key for min's M3..M4 window (P1-5).
        // When `s_e_rx_pending` becomes `None` after commit-deadline timeout, keep the previous
        // receive-only pending key intact until a newer commit or peer boot_epoch replaces it!
        if let Some(pend) = s_e_rx_pending {
            st.k_pq_rx_pending = Some(Zeroizing::new(derive_pair_mac_pq_key(
                &classic_key,
                pend,
                self.my_id,
                peer_id,
            )));
            st.k_pq_rx_pending_peer_epoch = s_e_rx_pending_peer_epoch;
        }

        if degraded_zero {
            // Gate W2 Re-Audit P1-5 & N1: `S_e` remains valid when the WireGuard PSK falls to zero
            // (or on live wg interface re-creation). Keep `k_pq_cur`/`k_pq_prev` for BOTH TX and RX
            // so healthy transports 2..4 never break in either direction, and ONLY unlatch `k_classic`
            // for RX so a rebooted peer's classic frames are accepted immediately!
            st.classic_latched_off = false;
            return;
        }
        if s_e_cur.is_none() {
            st.k_pq_cur = None;
            st.k_pq_cur_peer_epoch = 0;
            st.k_pq_prev = None;
            st.k_pq_prev_peer_epoch = 0;
            // Preserve `k_pq_rx_pending` when rotation #1 is in-flight (`AwaitingM4`, P1-5)!
            if s_e_rx_pending.is_none() {
                st.classic_latched_off = false;
            }
            return;
        }
        if commit_gen > st.fallback_until_gen
            && (commit_gen != st.applied_gen || st.k_pq_cur.is_none())
        {
            let cur = s_e_cur.unwrap();
            st.k_pq_cur = Some(Zeroizing::new(derive_pair_mac_pq_key(
                &classic_key,
                cur,
                self.my_id,
                peer_id,
            )));
            st.k_pq_cur_peer_epoch = s_e_cur_peer_epoch;
            st.k_pq_prev = s_e_prev.map(|prev| {
                Zeroizing::new(derive_pair_mac_pq_key(
                    &classic_key,
                    prev,
                    self.my_id,
                    peer_id,
                ))
            });
            st.k_pq_prev_peer_epoch = s_e_prev_peer_epoch;
            if s_e_rx_pending.is_none() {
                st.k_pq_rx_pending = None;
                st.k_pq_rx_pending_peer_epoch = 0;
            }
            st.applied_gen = commit_gen;
        }
    }

    /// Re-enables `k_classic` ONLY for PQ keys negotiated under an older peer `boot_epoch`
    /// (`key_peer_epoch < new_boot_epoch`, Gate W2 P1-4). Never discards keys already negotiated
    /// under `>= new_boot_epoch`.
    fn on_peer_boot_epoch_change(&mut self, peer_id: NodeId, new_boot_epoch: u64) {
        if let Some(st) = self.pq_pair_mac.get_mut(&peer_id) {
            let mut dropped_cur = false;
            if st.k_pq_cur.is_some() && st.k_pq_cur_peer_epoch < new_boot_epoch {
                st.k_pq_cur = None;
                st.k_pq_cur_peer_epoch = 0;
                dropped_cur = true;
            }
            if st.k_pq_prev.is_some() && st.k_pq_prev_peer_epoch < new_boot_epoch {
                st.k_pq_prev = None;
                st.k_pq_prev_peer_epoch = 0;
            }
            if st.k_pq_rx_pending.is_some() && st.k_pq_rx_pending_peer_epoch < new_boot_epoch {
                st.k_pq_rx_pending = None;
                st.k_pq_rx_pending_peer_epoch = 0;
            }
            if dropped_cur {
                st.fallback_until_gen = st.applied_gen.max(st.last_seen_gen);
                st.classic_latched_off = false;
            }
        }
    }

    /// Clears local PQ pair-MAC keys and unlatches classic across all peers when our OWN
    /// `boot_epoch` bumps without a process restart (clock-step or epoch-echo heal, Gate W2 P1-4).
    pub(crate) fn on_local_boot_epoch_bump(&mut self) {
        // The bump may follow a local clock step, which every anchored offset now includes.
        self.last_baseline_sample.clear();
        for st in self.pq_pair_mac.values_mut() {
            st.fallback_until_gen = st.applied_gen.max(st.last_seen_gen);
            st.k_pq_cur = None;
            st.k_pq_cur_peer_epoch = 0;
            st.k_pq_prev = None;
            st.k_pq_prev_peer_epoch = 0;
            st.k_pq_rx_pending = None;
            st.k_pq_rx_pending_peer_epoch = 0;
            st.classic_latched_off = false;
        }
    }

    /// Active transmit `veer/v3` pair-MAC key for `peer_id`: prefers `k_pq_cur` when committed
    /// (retained across `degraded_zero` so healthy transports 2..4 keep PQ authentication),
    /// falling back to `k_classic` before first rotation or on peer/local `boot_epoch` advance.
    #[inline]
    fn tx_pair_mac_key(&self, peer_id: NodeId) -> Option<Zeroizing<[u8; 32]>> {
        if let Some(k_pq) = self
            .pq_pair_mac
            .get(&peer_id)
            .and_then(|s| s.k_pq_cur.as_deref())
        {
            return Some(Zeroizing::new(*k_pq));
        }
        self.registry
            .as_ref()?
            .pair_mac_key(peer_id)
            .map(Zeroizing::new)
    }

    /// Encodes a per-hop pair-MAC `StructureAck` (`MsgType 13`, `A3`) to `peer_id`.
    pub(crate) fn build_structure_ack_wire(
        &mut self,
        peer_id: NodeId,
        boot_epoch: u64,
        acked_origin: NodeId,
        acked_boot_epoch: u64,
        acked_seq: u32,
        base_caps: u8,
    ) -> Option<Vec<u8>> {
        let pair_key = self.tx_pair_mac_key(peer_id)?;
        self.p2p_ctl_seq = self.p2p_ctl_seq.wrapping_add(1).max(1);
        let pkt = StructureAckPacket {
            src: self.my_id,
            dst: peer_id,
            boot_epoch,
            seq: self.p2p_ctl_seq,
            acked_origin,
            acked_boot_epoch,
            acked_seq,
        };
        encode_v3_structure_ack(&pkt, self.local_caps16(base_caps), &pair_key).ok()
    }

    /// Builds a targeted single-origin ranged `Csnp` repair request `[target_origin, target_origin]`
    /// to `peer_id` using the shared monotonic `p2p_ctl_seq`, rate-limited to `<= 1/s` per origin (`W5 #2`).
    pub(crate) fn maybe_build_targeted_csnp_request(
        &mut self,
        peer_id: NodeId,
        target_origin: NodeId,
        boot_epoch: u64,
        base_caps: u8,
        now_raw_ns: i64,
    ) -> Option<Vec<u8>> {
        if self.active_epoch() != ActiveWireEpoch::V3 || target_origin == self.my_id {
            return None;
        }
        if let Some(&last_ns) = self.last_targeted_csnp_ns.get(&target_origin) {
            if now_raw_ns.saturating_sub(last_ns) < 1_000_000_000 {
                return None;
            }
        }
        let pair_key = self.tx_pair_mac_key(peer_id)?;
        let pkt = self.structure_db.build_targeted_csnp_packet(
            self.my_id,
            peer_id,
            boot_epoch,
            &mut self.p2p_ctl_seq,
            target_origin,
        );
        let wire = encode_v3_csnp(&pkt, self.local_caps16(base_caps), &pair_key).ok()?;
        if !self.last_targeted_csnp_ns.contains_key(&target_origin)
            && self.last_targeted_csnp_ns.len() >= 2048
        {
            if let Some(oldest) = self
                .last_targeted_csnp_ns
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(&k, _)| k)
            {
                self.last_targeted_csnp_ns.remove(&oldest);
            }
        }
        self.last_targeted_csnp_ns.insert(target_origin, now_raw_ns);
        self.structure_csnp_requests_total = self.structure_csnp_requests_total.saturating_add(1);
        Some(wire)
    }

    /// Builds periodic (every 30 s) per-adjacency pair-MAC `Csnp` summary frames (`MsgType 12`, `A3`).
    /// Between rounds, a healed adjacency gets one of its own, at most once per
    /// `CSNP_PULL_FLOOR_S`, so a flapping link cannot multiply the rounds.
    pub(crate) fn maybe_build_periodic_csnps(
        &mut self,
        peers: &[NodeId],
        boot_epoch: u64,
        base_caps: u8,
        mono_s: u64,
    ) -> Vec<(NodeId, Vec<u8>)> {
        if self.active_epoch() != ActiveWireEpoch::V3 || self.structure_db.is_empty() {
            return Vec::new();
        }
        let periodic = self.last_csnp_tx_s == 0 || mono_s.saturating_sub(self.last_csnp_tx_s) >= 30;
        if periodic {
            self.last_csnp_tx_s = mono_s;
        }
        let caps16 = self.local_caps16(base_caps);
        let mut out = Vec::new();
        if self.registry.is_none() {
            return out;
        }
        for &peer_id in peers {
            if periodic {
                self.csnp_owed.remove(&peer_id);
            } else {
                let floor_passed = self
                    .csnp_pulled_s
                    .get(&peer_id)
                    .is_none_or(|&t| mono_s.saturating_sub(t) >= CSNP_PULL_FLOOR_S);
                if !(floor_passed && self.csnp_owed.remove(&peer_id)) {
                    continue;
                }
                self.csnp_pulled_s.insert(peer_id, mono_s);
            }
            let Some(pair_key) = self.tx_pair_mac_key(peer_id) else {
                continue;
            };
            let packets = self.structure_db.build_csnp_packets(
                self.my_id,
                peer_id,
                boot_epoch,
                &mut self.p2p_ctl_seq,
            );
            for pkt in packets {
                if let Ok(wire) = encode_v3_csnp(&pkt, caps16, &pair_key) {
                    out.push((peer_id, wire));
                }
            }
        }
        out
    }

    /// Advances E3 single-epoch negotiation once per second based on live `LsaDb` origins.
    pub(crate) fn tick_e3_negotiation(
        &mut self,
        lsa_db: &LsaDb,
        mono_s: u64,
    ) -> Option<ActiveWireEpoch> {
        let has_valid = self.node_identity.is_some() && self.registry.is_some();
        let has_remote = lsa_db.has_remote_origins(self.my_id);
        let all_v3_ready = if let Some(ref reg) = self.registry {
            let enforce = self.mode == IdentityMode::Enforce;
            // An Enforce node on v3 that hears nobody stays there: silence is not a v2-only origin.
            (enforce && !has_remote && self.active_epoch() == ActiveWireEpoch::V3)
                || lsa_db.all_origins_satisfy(LSA_CAP_V3_READY, |orig| {
                    if orig == self.my_id {
                        return true;
                    }
                    if enforce {
                        reg.is_active(orig)
                    } else {
                        !matches!(reg.lookup(orig), veer_common::RegistryLookup::Revoked)
                    }
                })
        } else {
            false
        };
        let transition = self.epoch_ctl.evaluate(
            self.mode,
            self.wire_epoch_cfg,
            has_valid,
            has_remote,
            all_v3_ready,
            mono_s,
        );
        if transition == Some(ActiveWireEpoch::V3) {
            self.v2_probe_peers.clear();
            self.v3_entered_at_ns = None;
        } else if transition == Some(ActiveWireEpoch::V2) {
            self.v3_entered_at_ns = None;
        }
        transition
    }

    /// Wraps an already-encoded v2 flooded frame (`MsgType 4..=9`) into a signed `veer/v3`
    /// frame when active TX epoch is `V3`; returns `v2_wire` unchanged in `V2` epoch.
    pub(crate) fn wrap_origin_flood_v2(&self, v2_wire: Vec<u8>, base_caps: u8) -> Vec<u8> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return v2_wire;
        }
        let Some(ref id) = self.node_identity else {
            return v2_wire;
        };
        if v2_wire.len() < 24 {
            return v2_wire;
        }
        let Some(mtype) = MsgType::from_u8_v3(v2_wire[0] & 0x0f) else {
            return v2_wire;
        };
        let ttl = v2_wire[1];
        let boot_epoch = u64::from_be_bytes(v2_wire[8..16].try_into().unwrap());
        let seq_u64 = u64::from_be_bytes(v2_wire[16..24].try_into().unwrap());
        let seq = (seq_u64 as u32).max(1);
        let frag = if mtype == MsgType::EdgeLsa {
            V3Header::pack_frag(v2_wire[5], v2_wire[6])
        } else {
            0
        };
        let hdr = V3Header {
            ttl,
            msg_type: mtype,
            ttl_init: ttl,
            node_id: self.my_id,
            caps16: self.local_caps16(base_caps),
            boot_epoch,
            seq,
            probe_interval_log2: 0,
            frag,
            payload_len: 0,
        };
        wrap_v2_wire_as_v3_flooded(&v2_wire, hdr, id).unwrap_or(v2_wire)
    }

    /// Zero-allocation wrapper for stack-allocated `[u8; 72]` v2 probes (`Cow::Borrowed` in `V2`).
    pub(crate) fn wrap_origin_probe_v2<'a>(
        &self,
        peer_id: NodeId,
        v2_probe: &'a [u8; 72],
        base_caps: u8,
        probe_interval_log2: u8,
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return std::borrow::Cow::Borrowed(&v2_probe[..]);
        }
        std::borrow::Cow::Owned(self.wrap_origin_p2p_v2(
            peer_id,
            v2_probe.to_vec(),
            base_caps,
            probe_interval_log2,
        ))
    }

    /// Pair MAC key to wrap a p2p frame to `peer_id` in `veer/v3`, or `None` while such frames
    /// have to leave as `veer/v2`.
    fn p2p_v3_pair_key(&self, peer_id: NodeId) -> Option<Zeroizing<[u8; 32]>> {
        if self.active_epoch() != ActiveWireEpoch::V3 {
            return None;
        }
        let reg = self.registry.as_ref()?;
        if reg.has_role(peer_id, "legacy-v2") || self.v2_probe_peers.contains(&peer_id) {
            return None;
        }
        self.tx_pair_mac_key(peer_id)
    }

    /// Whether probes to `peer_id` leave as `veer/v3`. A `veer/v2` probe carries no cadence, so
    /// the peer would expect the base interval however far the sender had stretched.
    pub(crate) fn probe_wraps_v3(&self, peer_id: NodeId) -> bool {
        self.p2p_v3_pair_key(peer_id).is_some()
    }

    /// Records a verified, replay-accepted v2 probe peer while this node transmits v3 probes.
    /// Callers must invoke this only after the full receive-side probe checks succeed.
    pub(crate) fn note_v2_probe_peer(&mut self, peer_id: NodeId) {
        if self.active_epoch() == ActiveWireEpoch::V3 && self.v2_probe_peers.len() < 1024 {
            self.v2_probe_peers.insert(peer_id);
        }
    }

    /// Wraps an already-encoded v2 p2p frame (`Probe` / `MtuProbe`) into a pair-MAC `veer/v3`
    /// frame when active TX epoch is `V3` and peer has an active pair MAC key.
    pub(crate) fn wrap_origin_p2p_v2(
        &self,
        peer_id: NodeId,
        v2_wire: Vec<u8>,
        base_caps: u8,
        probe_interval_log2: u8,
    ) -> Vec<u8> {
        let Some(pair_key) = self.p2p_v3_pair_key(peer_id) else {
            return v2_wire;
        };
        if v2_wire.len() < 24 {
            return v2_wire;
        }
        let Some(mtype) = MsgType::from_u8_v3(v2_wire[0] & 0x0f) else {
            return v2_wire;
        };
        let boot_epoch = u64::from_be_bytes(v2_wire[8..16].try_into().unwrap());
        let seq = if mtype == MsgType::MtuProbe {
            u32::from_be_bytes(v2_wire[16..20].try_into().unwrap()).max(1)
        } else {
            (u64::from_be_bytes(v2_wire[16..24].try_into().unwrap()) as u32).max(1)
        };
        let hdr = V3Header {
            ttl: 1,
            msg_type: mtype,
            ttl_init: 1,
            node_id: self.my_id,
            caps16: self.local_caps16(base_caps),
            boot_epoch,
            seq,
            probe_interval_log2,
            frag: 0,
            payload_len: 0,
        };
        wrap_v2_wire_as_v3_p2p(&v2_wire, hdr, &pair_key).unwrap_or(v2_wire)
    }

    /// Dual-epoch RX decoder enforcing the strict dedup-before-verify pipeline (with per-ingress
    /// peer damping `W5 #5`) on `veer/v3` frames while retaining `veer/v2` compatibility for E3.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_rx_frame(
        &mut self,
        from_peer: NodeId,
        data: &[u8],
        rx_ns: i64,
        psk: &[u8; 32],
        key_cache: &mut NodeKeyCache,
        lsa_db: &LsaDb,
        flex_rt: &FlexAlgoRuntime,
        _edge_tx_db: &EdgeTransportDb,
        _wg_nat: &WgNatRuntime,
    ) -> RxDecodeOutcome {
        if p2p_endpoint_mismatch(data, from_peer, self.my_id) {
            return RxDecodeOutcome::Rejected;
        }
        if self.mode == IdentityMode::Enforce
            && data
                .first()
                .is_some_and(|&first| first >> 4 == PROTOCOL_VERSION)
        {
            if let Some(reg) = self.registry.as_ref() {
                match reg.lookup(from_peer) {
                    veer_common::RegistryLookup::Revoked => {
                        self.counters.revoked = self.counters.revoked.saturating_add(1);
                        return RxDecodeOutcome::Rejected;
                    }
                    veer_common::RegistryLookup::Unknown => {
                        self.counters.unknown_node = self.counters.unknown_node.saturating_add(1);
                        return RxDecodeOutcome::Rejected;
                    }
                    veer_common::RegistryLookup::Active(_) => {}
                }
            }
        }
        if self.active_epoch() == ActiveWireEpoch::V3 && self.v3_entered_at_ns.is_none() {
            self.v3_entered_at_ns = Some(rx_ns);
        }
        if data.first() == Some(&PROTOCOL_VERSION_V3) {
            let Some(ref reg) = self.registry else {
                return RxDecodeOutcome::Rejected;
            };
            let Some(mtype) = data.get(2).and_then(|&b| MsgType::from_u8_v3(b)) else {
                return RxDecodeOutcome::Rejected;
            };
            if veer_common::is_v3_flooded_type(mtype) {
                // Extract unverified subkey for per-algo / per-target dedup without decoding full payload.
                let v3_payload = data.get(veer_common::V3_HEADER_LEN..).unwrap_or(&[]);
                let subkey: u16 = match mtype {
                    MsgType::FlexAlgo => v3_payload.get(4).copied().unwrap_or(0) as u16,
                    MsgType::EndpointObserve | MsgType::PunchCoord if v3_payload.len() >= 6 => {
                        u16::from_be_bytes([v3_payload[4], v3_payload[5]])
                    }
                    _ => 0,
                };
                let seen_map = &self.v3_flood_seen;
                let sdb = &self.structure_db;
                let res = verify_v3_flooded_frame_from_peer(
                    data,
                    from_peer,
                    reg,
                    &mut self.verify_limiter,
                    &mut self.ingress_damper,
                    &mut self.counters,
                    rx_ns,
                    |hdr| match hdr.msg_type {
                        MsgType::EdgeLsa => lsa_db.would_reject_stale_or_dup(
                            hdr.node_id,
                            hdr.boot_epoch,
                            hdr.seq as u64,
                            hdr.frag_idx(),
                            hdr.frag_cnt(),
                        ),
                        MsgType::FlexAlgo => flex_rt.adverts.would_reject_stale_or_dup(
                            hdr.node_id,
                            &(subkey as u8),
                            hdr.boot_epoch,
                            hdr.seq as u64,
                        ),
                        MsgType::StructureLsa => {
                            sdb.would_reject_stale_or_dup(hdr.node_id, hdr.boot_epoch, hdr.seq)
                        }
                        MsgType::MetricLsa => {
                            let fsub = hdr.frag as u16;
                            window_would_reject(
                                seen_map.get(&(hdr.msg_type as u8, hdr.node_id, fsub)),
                                hdr.boot_epoch,
                                hdr.seq,
                            )
                        }
                        _ => window_would_reject(
                            seen_map.get(&(hdr.msg_type as u8, hdr.node_id, subkey)),
                            hdr.boot_epoch,
                            hdr.seq,
                        ),
                    },
                );
                match res {
                    V3FloodVerifyResult::Accepted { hdr, payload } => {
                        self.v2_probe_peers.remove(&hdr.node_id);
                        self.epoch_ctl.note_v3_frame();
                        let prev_verified_ep = self
                            .peer_verified_epoch
                            .get(&hdr.node_id)
                            .copied()
                            .unwrap_or(0);
                        if prev_verified_ep > 0 && hdr.boot_epoch > prev_verified_ep {
                            self.on_peer_boot_epoch_change(hdr.node_id, hdr.boot_epoch);
                        }
                        if hdr.boot_epoch > prev_verified_ep {
                            self.peer_verified_epoch.insert(hdr.node_id, hdr.boot_epoch);
                        }
                        let prev_ep = self.v3_seen.get(&hdr.node_id).copied().unwrap_or(0);
                        if hdr.boot_epoch > prev_ep {
                            self.v3_seen.insert(hdr.node_id, hdr.boot_epoch);
                            self.v06_hold_grace.remove(&hdr.node_id);
                        }
                        match hdr.msg_type {
                            MsgType::StructureLsa => {
                                match decode_structure_lsa_payload(&hdr, payload) {
                                    Ok(pkt) => RxDecodeOutcome::StructureLsa(pkt),
                                    Err(_) => RxDecodeOutcome::Rejected,
                                }
                            }
                            MsgType::MetricLsa => match decode_metric_lsa_payload(&hdr, payload) {
                                Ok(pkt) => {
                                    let fsub = hdr.frag as u16;
                                    window_record(
                                        &mut self.v3_flood_seen,
                                        (hdr.msg_type as u8, hdr.node_id, fsub),
                                        hdr.boot_epoch,
                                        hdr.seq,
                                        rx_ns,
                                    );
                                    RxDecodeOutcome::MetricLsa(pkt)
                                }
                                Err(_) => RxDecodeOutcome::Rejected,
                            },
                            MsgType::DynFloodTopo => RxDecodeOutcome::DuplicateV3, // reserved v0.8
                            _ => match decode_v3_legacy_payload(&hdr, payload) {
                                Ok(pkt) => {
                                    if !matches!(hdr.msg_type, MsgType::EdgeLsa | MsgType::FlexAlgo)
                                    {
                                        window_record(
                                            &mut self.v3_flood_seen,
                                            (hdr.msg_type as u8, hdr.node_id, subkey),
                                            hdr.boot_epoch,
                                            hdr.seq,
                                            rx_ns,
                                        );
                                    }
                                    RxDecodeOutcome::Ok {
                                        pkt,
                                        is_v3: true,
                                        probe_interval_log2: 0,
                                    }
                                }
                                Err(_) => RxDecodeOutcome::Rejected,
                            },
                        }
                    }
                    V3FloodVerifyResult::Duplicate => RxDecodeOutcome::DuplicateV3,
                    _ => RxDecodeOutcome::Rejected,
                }
            } else {
                let hinted_peer = data
                    .get(4..6)
                    .and_then(|b| NodeId::new(u16::from_be_bytes([b[0], b[1]])).ok());
                let (pq_cur, pq_prev, pq_pending, allow_classic) = hinted_peer
                    .and_then(|pid| self.pq_pair_mac.get(&pid))
                    .map(|st| {
                        (
                            st.k_pq_cur.as_deref(),
                            st.k_pq_prev.as_deref(),
                            st.k_pq_rx_pending.as_deref(),
                            !st.classic_latched_off,
                        )
                    })
                    .unwrap_or((None, None, None, true));
                match verify_v3_p2p_frame_keys(
                    data,
                    reg,
                    pq_cur,
                    pq_prev,
                    pq_pending,
                    allow_classic,
                    &mut self.counters,
                ) {
                    Ok((hdr, payload, key_kind)) => {
                        match key_kind {
                            PairMacKeyKind::PqCur => {
                                self.pair_mac_counters.pq_cur =
                                    self.pair_mac_counters.pq_cur.saturating_add(1);
                                self.pq_pair_mac
                                    .entry(hdr.node_id)
                                    .or_default()
                                    .classic_latched_off = true;
                            }
                            PairMacKeyKind::PqPrev => {
                                self.pair_mac_counters.pq_prev =
                                    self.pair_mac_counters.pq_prev.saturating_add(1);
                                if let Some(st) = self.pq_pair_mac.get_mut(&hdr.node_id) {
                                    if st.k_pq_cur.is_some() {
                                        st.classic_latched_off = true;
                                    }
                                }
                            }
                            PairMacKeyKind::Classic => {
                                self.pair_mac_counters.classic =
                                    self.pair_mac_counters.classic.saturating_add(1);
                            }
                        }
                        let prev_verified_ep = self
                            .peer_verified_epoch
                            .get(&hdr.node_id)
                            .copied()
                            .unwrap_or(0);
                        // Gate W2 P1-4: NEVER fall back on a frame just verified under PqCur!
                        if key_kind != PairMacKeyKind::PqCur
                            && prev_verified_ep > 0
                            && hdr.boot_epoch > prev_verified_ep
                        {
                            self.on_peer_boot_epoch_change(hdr.node_id, hdr.boot_epoch);
                        }
                        if hdr.boot_epoch > prev_verified_ep {
                            self.peer_verified_epoch.insert(hdr.node_id, hdr.boot_epoch);
                        }
                        // v0.6.0 peers in V2 reply reactively with v3 StructureAck when receiving
                        // our v3 StructureLsa even while still in their 3 * lsa_ttl_s V2 hold.
                        // Only originated V3 p2p frames (Probe/MtuProbe/Csnp) prove the peer's TX
                        // epoch is V3; latching v3_seen on StructureAck would drop v0.6.0 v2
                        // probes for the entire 30 s startup hold.
                        if hdr.msg_type != MsgType::StructureAck {
                            self.v2_probe_peers.remove(&hdr.node_id);
                            self.epoch_ctl.note_v3_frame();
                            let prev_ep = self.v3_seen.get(&hdr.node_id).copied().unwrap_or(0);
                            if hdr.boot_epoch > prev_ep {
                                self.v3_seen.insert(hdr.node_id, hdr.boot_epoch);
                                self.v06_hold_grace.remove(&hdr.node_id);
                            }
                        }
                        match hdr.msg_type {
                            MsgType::Csnp => match decode_csnp_payload(&hdr, payload) {
                                Ok(pkt) => RxDecodeOutcome::Csnp(pkt),
                                Err(_) => RxDecodeOutcome::Rejected,
                            },
                            MsgType::StructureAck => {
                                match decode_structure_ack_payload(&hdr, payload) {
                                    Ok(pkt) => RxDecodeOutcome::StructureAck(pkt),
                                    Err(_) => RxDecodeOutcome::Rejected,
                                }
                            }
                            _ => match decode_v3_legacy_payload(&hdr, payload) {
                                Ok(pkt) => RxDecodeOutcome::Ok {
                                    pkt,
                                    is_v3: true,
                                    probe_interval_log2: hdr.probe_interval_log2,
                                },
                                Err(_) => RxDecodeOutcome::Rejected,
                            },
                        }
                    }
                    Err(_) => RxDecodeOutcome::Rejected,
                }
            }
        } else {
            // Legacy veer/v2 frame:
            // - In Off/Observe: accepted under PSK for zero-friction mixed-version migration.
            // - In Enforce (P1-1):
            //   1. Revoked origins are rejected (`counters.revoked += 1`).
            //   2. Unknown origins (not in admin-signed registry) are rejected (`counters.unknown_node += 1`),
            //      preventing unknown-ID forced downgrade attacks.
            //   3. While this node is on v3, active origins without the signed `legacy-v2` role are
            //      rejected on v2: flooded frames always (10 s grace after a v2 -> v3 upgrade), probes
            //      once v3 traffic from them has been seen at >= boot_epoch (`v3_seen` latch).
            match decode_packet_with_cache(data, psk, key_cache) {
                Ok(pkt) => {
                    if self.mode == IdentityMode::Enforce {
                        if let Some(ref reg) = self.registry {
                            let (origin, pkt_epoch) = match &pkt {
                                Packet::Probe(p) => (p.src, p.boot_epoch),
                                Packet::MtuProbe(p) => (p.src, p.boot_epoch),
                                Packet::EdgeLsa(p) => (p.origin, p.boot_epoch),
                                Packet::FlexAlgo(p) => (p.origin, p.boot_epoch),
                                Packet::EndpointObserve(p) => (p.origin, p.boot_epoch),
                                Packet::PunchCoord(p) => (p.origin, p.boot_epoch),
                                Packet::EdgeAttr(p) => (p.origin, p.boot_epoch),
                                Packet::EdgeTransport(p) => (p.origin, p.boot_epoch),
                            };
                            match reg.lookup(origin) {
                                veer_common::RegistryLookup::Revoked => {
                                    self.counters.revoked = self.counters.revoked.saturating_add(1);
                                    return RxDecodeOutcome::Rejected;
                                }
                                veer_common::RegistryLookup::Unknown => {
                                    self.counters.unknown_node =
                                        self.counters.unknown_node.saturating_add(1);
                                    return RxDecodeOutcome::Rejected;
                                }
                                veer_common::RegistryLookup::Active(_) => {
                                    let allow_legacy = reg.has_role(origin, "legacy-v2");
                                    if !allow_legacy && self.active_epoch() == ActiveWireEpoch::V3 {
                                        // Allow 10 s silent drop during V2->V3 cluster upgrade so
                                        // in-flight relayed v2 frames across staggered multi-hop
                                        // fleets do not pollute bad_sig.
                                        let in_upgrade_grace =
                                            self.v3_entered_at_ns.is_some_and(|t0| {
                                                rx_ns.saturating_sub(t0) <= 10_000_000_000
                                            });
                                        let latched = self
                                            .v3_seen
                                            .get(&origin)
                                            .is_some_and(|&v3_ep| pkt_epoch <= v3_ep);
                                        // Every PSK holder can sign a v2 flood for any origin with any
                                        // boot_epoch, so the latch alone cannot stop a forgery. Probes
                                        // come from the peer's own tunnel address; a peer that restarts
                                        // on v2 must still be able to reach us with them.
                                        let is_p2p =
                                            matches!(pkt, Packet::Probe(_) | Packet::MtuProbe(_));
                                        if latched || !(is_p2p || in_upgrade_grace) {
                                            // A genuine v0.6.0 peer starts in V2 and emits v2 EdgeLsa
                                            // carrying LSA_CAP_V3_READY during its `3 * lsa_ttl_s` E3
                                            // hold before upgrading to V3. Keep rejecting the frame
                                            // (never populate LsaDb or downgrade V3), but suppress
                                            // `bad_sig` for at most one `(hold_s + 10 s)` startup
                                            // window per unlatched active origin so rolling v0.6/v0.7
                                            // upgrades do not trip false bad_sig alarms.
                                            let in_v06_hold_grace = !latched
                                                && matches!(
                                                    pkt,
                                                    Packet::EdgeLsa(ref e)
                                                        if (e.caps & LSA_CAP_V3_READY) != 0
                                                )
                                                && {
                                                    let first_ns = *self
                                                        .v06_hold_grace
                                                        .entry(origin)
                                                        .or_insert(rx_ns);
                                                    rx_ns.saturating_sub(first_ns)
                                                        <= self.v06_hold_grace_ns
                                                };
                                            if !in_upgrade_grace && !in_v06_hold_grace {
                                                self.counters.bad_sig =
                                                    self.counters.bad_sig.saturating_add(1);
                                            }
                                            return RxDecodeOutcome::Rejected;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    RxDecodeOutcome::Ok {
                        pkt,
                        is_v3: false,
                        probe_interval_log2: 0,
                    }
                }
                Err(WireError::TooShort) | Err(_) => RxDecodeOutcome::Rejected,
            }
        }
    }
}

/// Decrements TTL in-place on either a `veer/v3` frame (preserving Ed25519 signature) or
/// a `veer/v2` frame using `v2_dec`.
#[inline]
pub(crate) fn decrement_frame_ttl_in_place<F>(buf: &mut [u8], is_v3: bool, v2_dec: F) -> Option<u8>
where
    F: FnOnce(&mut [u8]) -> Option<u8>,
{
    if is_v3 {
        decrement_v3_ttl_in_place(buf)
    } else {
        v2_dec(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use veer_common::{
        encode_edge_lsa_fragments_with_caps, encode_hex, EdgeLsaEntry, RegistryNodeRecord,
        LSA_CAP_FLEX_ALGO, LSA_CAP_MULTI_TRANSPORT, LSA_CAP_WG_NAT,
    };

    fn mk_id_rt(
        my_id: u16,
        seeds: &[(u16, [u8; 32])],
        mode: IdentityMode,
        wire_epoch: WireEpochMode,
    ) -> IdentityRuntime {
        let admin_seed = [0xEE; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: seeds
                .iter()
                .map(|&(nid, s)| {
                    let id = NodeIdentity::from_seed(s).unwrap();
                    RegistryNodeRecord {
                        node_id: nid,
                        ed25519_pk: encode_hex(&id.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: false,
                    }
                })
                .collect(),
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let my_seed = seeds.iter().find(|&&(nid, _)| nid == my_id).unwrap().1;
        let my_nid = NodeId::new(my_id).unwrap();
        let my_id_obj = NodeIdentity::from_seed(my_seed).unwrap();
        let vr = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), my_nid, &my_id_obj).unwrap();
        IdentityRuntime {
            mode,
            wire_epoch_cfg: wire_epoch,
            my_id: my_nid,
            node_identity: Some(my_id_obj),
            registry: Some(vr),
            verify_limiter: OriginVerifyLimiter::default(),
            ingress_damper: IngressVerifyDamper::default(),
            counters: IdentityVerifyCounters::default(),
            pair_mac_counters: PairMacCounters::default(),
            pq_pair_mac: BTreeMap::new(),
            last_pq_sync_version: u64::MAX,
            epoch_ctl: WireEpochController::new(5),
            structure_db: StructureDb::new(300, 64),
            ua_alloc: UaAllocator::default(),
            ua_state_path: None,
            ua_restore: None,
            stage0_mc_verified: true,
            stage0_end_dx2_verified: true,
            local_end_dx2_ready: false,
            usid_max_containers: 2,
            admin_pk: Some(admin.ed25519_pk()),
            registry_path: String::new(),
            registry_state_path: String::new(),
            active_registry_canonical: reg.canonical_bytes().ok(),
            registry_reloads_ok: 0,
            registry_reloads_rollback_rejected: 0,
            registry_reloads_invalid: 0,
            structure_csnp_requests_total: 0,
            last_targeted_csnp_ns: BTreeMap::new(),
            structure_seq: 0,
            metric_seq: 0,
            p2p_ctl_seq: 0,
            last_structure_tx_s: 0,
            last_metric_tx_s: 0,
            last_csnp_tx_s: 0,
            last_structure_hash: [0u8; 32],
            last_baseline_sample: BTreeMap::new(),
            down_peers: std::collections::BTreeSet::new(),
            csnp_owed: std::collections::BTreeSet::new(),
            csnp_pulled_s: BTreeMap::new(),
            adj_overflow_logged: false,
            last_sent_metric: BTreeMap::new(),
            v3_seen: BTreeMap::new(),
            peer_verified_epoch: BTreeMap::new(),
            v3_entered_at_ns: None,
            v06_hold_grace: BTreeMap::new(),
            v06_hold_grace_ns: 15_000_000_000,
            v2_probe_peers: std::collections::BTreeSet::new(),
            csnp_hw: BTreeMap::new(),
            v3_flood_seen: BTreeMap::new(),
        }
    }

    fn decode_test_frame(
        rt: &mut IdentityRuntime,
        from_peer: NodeId,
        data: &[u8],
        rx_ns: i64,
        psk: &[u8; 32],
    ) -> RxDecodeOutcome {
        let cfg = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        let mut key_cache = NodeKeyCache::new();
        let lsa_db = LsaDb::new(10);
        let flex_rt = FlexAlgoRuntime::new(&cfg);
        let edge_tx_db = EdgeTransportDb::new(10);
        let wg_nat = WgNatRuntime::new(&cfg);
        rt.decode_rx_frame(
            from_peer,
            data,
            rx_ns,
            psk,
            &mut key_cache,
            &lsa_db,
            &flex_rt,
            &edge_tx_db,
            &wg_nat,
        )
    }

    #[test]
    fn v2_p2p_source_must_match_ingress_before_state() {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32])];
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let psk = [0x42u8; 32];
        let k2 = veer_common::derive_node_key(&psk, n2);
        let k3 = veer_common::derive_node_key(&psk, n3);
        let probe = |src: NodeId, key: &[u8; 32], seq: u64| {
            veer_common::encode_probe_with_key(
                &veer_common::ProbePacket {
                    src,
                    dst: n1,
                    flags: 0,
                    boot_epoch: u64::MAX,
                    seq,
                    tx_mono_raw_ns: 1000,
                    active_tx_id: 0,
                    probe_tx_id: 0,
                    echo_peer_epoch: 0,
                    echo_seq: 0,
                    echo_dwell_ns: 0,
                },
                key,
            )
            .unwrap()
        };

        for (mode, wire_epoch, starts_in_v3) in [
            (IdentityMode::Off, WireEpochMode::V2, false),
            (IdentityMode::Observe, WireEpochMode::V2, false),
            (IdentityMode::Observe, WireEpochMode::Auto, true),
            (IdentityMode::Enforce, WireEpochMode::V2, false),
            (IdentityMode::Enforce, WireEpochMode::Auto, true),
        ] {
            let mut rt = mk_id_rt(1, &seeds, mode, wire_epoch);
            if starts_in_v3 {
                rt.epoch_ctl = WireEpochController::starting_in_v3(5);
            }
            let forged = probe(n3, &k3, 1);
            assert!(matches!(
                decode_test_frame(&mut rt, n2, &forged, 1_000_000_000, &psk),
                RxDecodeOutcome::Rejected
            ));
            assert!(!rt.v2_probe_peers.contains(&n3));
            if starts_in_v3 {
                assert!(rt.probe_wraps_v3(n3));
                let mut rt3 = mk_id_rt(3, &seeds, mode, wire_epoch);
                rt3.epoch_ctl = WireEpochController::starting_in_v3(5);
                let v3_forged = rt3.wrap_origin_p2p_v2(n1, forged.to_vec(), 0, 0);
                assert_eq!(v3_forged[0], PROTOCOL_VERSION_V3);
                assert!(matches!(
                    decode_test_frame(&mut rt, n2, &v3_forged, 1_500_000_000, &psk),
                    RxDecodeOutcome::Rejected
                ));
                assert!(rt.v3_entered_at_ns.is_none());
                assert!(!rt.peer_verified_epoch.contains_key(&n3));
            }

            let legitimate = probe(n2, &k2, 2);
            assert!(matches!(
                decode_test_frame(&mut rt, n2, &legitimate, 2_000_000_000, &psk),
                RxDecodeOutcome::Ok { is_v3: false, .. }
            ));
            if starts_in_v3 {
                rt.note_v2_probe_peer(n2);
                assert!(rt.v2_probe_peers.contains(&n2));
            }
        }

        // A relayed LSA still names its origin rather than the direct ingress peer.
        let mut relay_rt = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::V2);
        let relay_entry = EdgeLsaEntry {
            peer_id: n1,
            flags: 2,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 10_000,
        };
        let lsa = encode_edge_lsa_fragments_with_caps(
            n3,
            4,
            1,
            1,
            0,
            std::slice::from_ref(&relay_entry),
            &k3,
        )
        .unwrap();
        assert!(matches!(
            decode_test_frame(&mut relay_rt, n2, &lsa[0], 1_000_000_000, &psk),
            RxDecodeOutcome::Ok {
                pkt: Packet::EdgeLsa(_),
                is_v3: false,
                ..
            }
        ));
    }

    #[test]
    fn enforce_rejects_v2_from_revoked_ingress() {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32])];
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let admin_seed = [0xEE; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let psk = [0x42u8; 32];
        let k3 = veer_common::derive_node_key(&psk, n3);
        let relay_entry = EdgeLsaEntry {
            peer_id: n1,
            flags: 2,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 10_000,
        };
        let lsa = encode_edge_lsa_fragments_with_caps(
            n3,
            4,
            1,
            1,
            0,
            std::slice::from_ref(&relay_entry),
            &k3,
        )
        .unwrap();

        let mut revoked_reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: seeds
                .iter()
                .map(|&(nid, seed)| RegistryNodeRecord {
                    node_id: nid,
                    ed25519_pk: encode_hex(&NodeIdentity::from_seed(seed).unwrap().ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: nid == 2,
                })
                .collect(),
        };
        revoked_reg.sign_with_admin(admin_seed).unwrap();
        let mut rt = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::V2);
        rt.registry = Some(
            VerifiedRegistry::build(
                &revoked_reg,
                &admin.ed25519_pk(),
                n1,
                &NodeIdentity::from_seed([1; 32]).unwrap(),
            )
            .unwrap(),
        );
        assert!(matches!(
            decode_test_frame(&mut rt, n2, &lsa[0], 1_000_000_000, &psk),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt.counters.revoked, 1);
        assert!(!rt.v2_probe_peers.contains(&n2));

        let mut removed_reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: seeds
                .iter()
                .filter(|&&(nid, _)| nid != 2)
                .map(|&(nid, seed)| RegistryNodeRecord {
                    node_id: nid,
                    ed25519_pk: encode_hex(&NodeIdentity::from_seed(seed).unwrap().ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                })
                .collect(),
        };
        removed_reg.sign_with_admin(admin_seed).unwrap();
        let mut unknown_rt = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::V2);
        unknown_rt.registry = Some(
            VerifiedRegistry::build(
                &removed_reg,
                &admin.ed25519_pk(),
                n1,
                &NodeIdentity::from_seed([1; 32]).unwrap(),
            )
            .unwrap(),
        );
        assert!(matches!(
            decode_test_frame(&mut unknown_rt, n2, &lsa[0], 1_000_000_000, &psk),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(unknown_rt.counters.unknown_node, 1);
    }

    /// Simulates MX-N4: 2 x v0.5.0 + 2 x v0.6 stay v2; when v0.5 nodes leave, v0.6 nodes
    /// upgrade to v3 within 5 s hold and exchange signed v3 LSAs; v0.5 rejoin reverts to v2
    /// within one refresh.
    #[test]
    fn mx_n4_mixed_epoch_upgrade_and_v05_rejoin_revert() {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32]), (4, [4; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let mut rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let psk = [0x42; 32];
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        let mut lsa_db1 = LsaDb::new(10);

        let mk_lsa = |orig: u16, peer: u16, seq: u64, caps: u8| -> veer_common::EdgeLsaPacket {
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(orig).unwrap(),
                ttl: 4,
                boot_epoch: 100,
                lsa_seq: seq,
                frag_idx: 0,
                frag_cnt: 1,
                caps,
                entries: vec![EdgeLsaEntry {
                    peer_id: NodeId::new(peer).unwrap(),
                    flags: 2,
                    peer_epoch: 100,
                    raw_offset_ns: 10_000_000,
                    baseline_offset_ns: 10_000_000,
                    p95_offset_ns: 10_000_000,
                    jitter_us: 100,
                    loss_long_ppm: 0,
                    loss_short_ppm: 0,
                    capacity_mbps_x10: 3000,
                    residual_mbps_x10: 3000,
                    effective_mtu: 1420,
                    attr_gen16: 0,
                    indep_rtt_us: 20_000,
                }],
            }
        };

        // Phase 1: 2 x v0.5 (nodes 3, 4 without V3_READY) + 2 x v0.6 (nodes 1, 2 with V3_READY).
        let now0 = 10_000_000_000i64;
        lsa_db1.accept(mk_lsa(2, 1, 1, rt2.effective_lsa_caps(base_caps)), now0);
        lsa_db1.accept(mk_lsa(3, 1, 1, base_caps), now0); // v0.5.0!
        lsa_db1.accept(mk_lsa(4, 1, 1, base_caps), now0); // v0.5.0!
        for t in 10..20 {
            assert_eq!(rt1.tick_e3_negotiation(&lsa_db1, t), None);
            assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
        }

        // Phase 2: v0.5 nodes leave (LSAs expire after 10 s); node 2 refreshes with V3_READY.
        let now1 = now0 + 15_000_000_000;
        lsa_db1.accept(mk_lsa(2, 1, 2, rt2.effective_lsa_caps(base_caps)), now1);
        lsa_db1.expire(now1);
        for t in 25..30 {
            rt1.tick_e3_negotiation(&lsa_db1, t);
            assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
        }
        assert_eq!(
            rt1.tick_e3_negotiation(&lsa_db1, 30),
            Some(ActiveWireEpoch::V3)
        );
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);

        // Node 1 emits signed v3 EdgeLsa; Node 2 decodes it with Ed25519 verify!
        let k1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let frags = encode_edge_lsa_fragments_with_caps(
            NodeId::new(1).unwrap(),
            4,
            100,
            10,
            rt1.effective_lsa_caps(base_caps),
            &mk_lsa(1, 2, 10, base_caps).entries,
            &k1,
        )
        .unwrap();
        let v3_wire = rt1.wrap_origin_flood_v2(frags[0].clone(), base_caps);
        assert_eq!(v3_wire[0], PROTOCOL_VERSION_V3);
        let cfg2 = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 2
node_name = "n2"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        let flex_rt2 = FlexAlgoRuntime::new(&cfg2);
        let edge_tx_db2 = EdgeTransportDb::new(10);
        let wg_nat2 = WgNatRuntime::new(&cfg2);
        let lsa_db2 = LsaDb::new(10);
        let mut kc2 = NodeKeyCache::new();
        match rt2.decode_rx_frame(
            NodeId::new(1).unwrap(),
            &v3_wire,
            now1,
            &psk,
            &mut kc2,
            &lsa_db2,
            &flex_rt2,
            &edge_tx_db2,
            &wg_nat2,
        ) {
            RxDecodeOutcome::Ok {
                pkt: Packet::EdgeLsa(p),
                is_v3,
                ..
            } => {
                assert!(is_v3);
                assert_eq!(p.origin, NodeId::new(1).unwrap());
                assert_eq!(p.lsa_seq, 10);
            }
            _ => panic!("expected verified v3 EdgeLsa"),
        }
        assert_eq!(rt2.counters.ok, 1);

        // Phase 3: v0.5 node 3 rejoins via v2 LSA -> Node 1 reverts to V2 IMMEDIATELY!
        lsa_db1.accept(mk_lsa(3, 1, 2, base_caps), now1 + 1_000_000_000);
        assert_eq!(
            rt1.tick_e3_negotiation(&lsa_db1, 31),
            Some(ActiveWireEpoch::V2)
        );
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V2);
    }

    /// Gate check (plan §4.3): verify CPU at N=50 demand enforce (100 verifications/s) <= 2% of 1 core (< 20 ms/s).
    #[test]
    fn identity_verify_100_per_sec_cpu_budget() {
        let seeds = [(1, [1; 32]), (2, [2; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let psk = [0x42; 32];
        let k1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        // Force rt1 into V3 for signing benchmark.
        let mut lsa_db = LsaDb::new(10);
        lsa_db.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt2.effective_lsa_caps(base_caps),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt1.tick_e3_negotiation(&lsa_db, 1);
        rt1.tick_e3_negotiation(&lsa_db, 6);
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);

        let sample_entries = vec![EdgeLsaEntry {
            peer_id: NodeId::new(2).unwrap(),
            flags: 2,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 3000,
            residual_mbps_x10: 3000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }];
        let frames: Vec<Vec<u8>> = (1u64..=100)
            .map(|seq| {
                let frags = encode_edge_lsa_fragments_with_caps(
                    NodeId::new(1).unwrap(),
                    4,
                    1,
                    seq,
                    rt1.effective_lsa_caps(base_caps),
                    &sample_entries,
                    &k1,
                )
                .unwrap();
                rt1.wrap_origin_flood_v2(frags[0].clone(), base_caps)
            })
            .collect();

        let reg2 = rt2.registry.as_ref().unwrap();
        let mut lim = OriginVerifyLimiter::new(1000, 1000, 64);
        let mut cnt = IdentityVerifyCounters::default();
        let t0 = Instant::now();
        for f in &frames {
            assert!(matches!(
                veer_common::verify_v3_flooded_frame(
                    f,
                    reg2,
                    &mut lim,
                    &mut cnt,
                    1_000_000_000,
                    |_| false
                ),
                V3FloodVerifyResult::Accepted { .. }
            ));
        }
        let elapsed_us = t0.elapsed().as_micros();
        eprintln!(
            "BENCH identity_verify_100_ed25519: {elapsed_us}us ({:.2}% of 1 core/s)",
            elapsed_us as f64 / 10_000.0
        );
        assert_eq!(cnt.ok, 100);
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed_us <= 20_000,
            "100 Ed25519 verifications took {elapsed_us} us (> 20 ms / 2% CPU budget)"
        );
    }

    /// P1-1 + P1-8 regression: Enforce mode rejects unknown-ID v2 downgrade injection and
    /// forged active-origin v2 frames after v3 latch, while 64-bit seen-window accepts reordered
    /// multi-packet floods (`seq N+1` then `seq N`).
    #[test]
    fn enforce_blocks_v2_downgrade_and_forgery_and_window_accepts_reordered_floods() {
        let seeds = [(1, [1; 32]), (2, [2; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let mut rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let psk = [0x42; 32];
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        let cfg2 = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 2
node_name = "n2"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        let flex_rt2 = FlexAlgoRuntime::new(&cfg2);
        let edge_tx_db2 = EdgeTransportDb::new(10);
        let wg_nat2 = WgNatRuntime::new(&cfg2);
        let mut lsa_db2 = LsaDb::new(10);
        let mut kc2 = NodeKeyCache::new();

        // 1) Unknown node_id=99 v2 LSA MUST be rejected in Enforce mode!
        let k99 = veer_common::derive_node_key(&psk, NodeId::new(99).unwrap());
        let unk_v2 = encode_edge_lsa_fragments_with_caps(
            NodeId::new(99).unwrap(),
            4,
            10,
            1,
            base_caps,
            &[EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                flags: 2,
                peer_epoch: 10,
                raw_offset_ns: 10_000_000,
                baseline_offset_ns: 10_000_000,
                p95_offset_ns: 10_000_000,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 1000,
                effective_mtu: 1420,
                attr_gen16: 0,
                indep_rtt_us: 20_000,
            }],
            &k99,
        )
        .unwrap();
        assert!(matches!(
            rt2.decode_rx_frame(
                NodeId::new(1).unwrap(),
                &unk_v2[0],
                1_000_000_000,
                &psk,
                &mut kc2,
                &lsa_db2,
                &flex_rt2,
                &edge_tx_db2,
                &wg_nat2
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt2.counters.unknown_node, 1);

        // 2) Latch node 1 at boot_epoch=100 via authentic v3 frame, then reject forged v2 at epoch=100.
        let mut lsa_db1 = LsaDb::new(10);
        lsa_db1.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 100,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt2.effective_lsa_caps(base_caps),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt1.tick_e3_negotiation(&lsa_db1, 1);
        rt1.tick_e3_negotiation(&lsa_db1, 6);
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);
        let k1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let v2_from_1 = encode_edge_lsa_fragments_with_caps(
            NodeId::new(1).unwrap(),
            4,
            100,
            5,
            rt1.effective_lsa_caps(base_caps),
            &[EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                flags: 2,
                peer_epoch: 100,
                raw_offset_ns: 10_000_000,
                baseline_offset_ns: 10_000_000,
                p95_offset_ns: 10_000_000,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 1000,
                effective_mtu: 1420,
                attr_gen16: 0,
                indep_rtt_us: 20_000,
            }],
            &k1,
        )
        .unwrap();
        // Drive rt2 to V3 as well so steady-state v3_seen downgrade latch is active.
        lsa_db2.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(1).unwrap(),
                ttl: 4,
                boot_epoch: 100,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt1.effective_lsa_caps(base_caps),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt2.tick_e3_negotiation(&lsa_db2, 1);
        rt2.tick_e3_negotiation(&lsa_db2, 6);
        assert_eq!(rt2.active_epoch(), ActiveWireEpoch::V3);

        let v3_from_1 = rt1.wrap_origin_flood_v2(v2_from_1[0].clone(), base_caps);
        assert!(matches!(
            rt2.decode_rx_frame(
                NodeId::new(1).unwrap(),
                &v3_from_1,
                2_000_000_000,
                &psk,
                &mut kc2,
                &lsa_db2,
                &flex_rt2,
                &edge_tx_db2,
                &wg_nat2
            ),
            RxDecodeOutcome::Ok { is_v3: true, .. }
        ));
        // Forged v2 claiming node 1 at same epoch=100 MUST be rejected (past 10 s upgrade grace -> bad_sig++).
        assert!(matches!(
            rt2.decode_rx_frame(
                NodeId::new(1).unwrap(),
                &v2_from_1[0],
                15_000_000_000,
                &psk,
                &mut kc2,
                &lsa_db2,
                &flex_rt2,
                &edge_tx_db2,
                &wg_nat2
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt2.counters.bad_sig, 1);

        // 2b) Any PSK holder can also pick a boot_epoch ABOVE the latch and leave out V3_READY. Such a
        // frame must neither be accepted nor pull this node back to v2.
        let entry = EdgeLsaEntry {
            peer_id: NodeId::new(2).unwrap(),
            flags: 2,
            peer_epoch: 100,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        };
        for epoch in [101, u64::MAX] {
            let forged = encode_edge_lsa_fragments_with_caps(
                NodeId::new(1).unwrap(),
                4,
                epoch,
                1,
                base_caps,
                std::slice::from_ref(&entry),
                &k1,
            )
            .unwrap();
            let out = rt2.decode_rx_frame(
                NodeId::new(1).unwrap(),
                &forged[0],
                15_000_000_000,
                &psk,
                &mut kc2,
                &lsa_db2,
                &flex_rt2,
                &edge_tx_db2,
                &wg_nat2,
            );
            assert!(
                matches!(out, RxDecodeOutcome::Rejected),
                "forged v2 LSA at epoch {epoch} accepted"
            );
        }
        assert_eq!(rt2.counters.bad_sig, 3);

        // 3) P1-8: 64-bit seen-window accepts reordered seq 10 then seq 9, rejects duplicate seq 9.
        let mut win = BTreeMap::new();
        let key = (9u8, NodeId::new(1).unwrap(), 0u16);
        assert!(!window_would_reject(win.get(&key), 100, 10));
        window_record(&mut win, key, 100, 10, 1_000_000_000);
        assert!(!window_would_reject(win.get(&key), 100, 9));
        window_record(&mut win, key, 100, 9, 1_000_000_000);
        assert!(window_would_reject(win.get(&key), 100, 9));
        assert!(window_would_reject(win.get(&key), 100, 10));
    }

    /// Gate W5 P1-4 regression: sender updates baseline sample only when dt >= 5 s (non-zero slope)
    /// and receiver `LsaDb::all_entries_extrapolated` applies `baseline + slope * dt`.
    #[test]
    fn a2_drift_slope_computed_over_5s_and_extrapolated_at_receiver() {
        let seeds = [(1, [1; 32]), (2, [2; 32])];
        let mut rt1 = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let base_caps = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        let cfg1 = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        // Force rt1 to V3.
        let mut lsa_db1 = LsaDb::new(10);
        lsa_db1.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt2.effective_lsa_caps(base_caps),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt1.tick_e3_negotiation(&lsa_db1, 1);
        rt1.tick_e3_negotiation(&lsa_db1, 6);
        assert_eq!(rt1.active_epoch(), ActiveWireEpoch::V3);

        let mut lsa_seq = 1u64;
        let mut limiter = veer_common::OriginationLimiter::new(0, 30_000);
        // Feed 1 s ticks with +20,000 ns/s (20 ppm) steady drift from t=10s to t=15s.
        let mut last_wire = Vec::new();
        for t in 10u64..=15 {
            let base_ns = 10_000_000i64 + ((t - 10) as i64) * 20_000;
            let entries = vec![EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                flags: 2,
                peer_epoch: 1,
                raw_offset_ns: base_ns,
                baseline_offset_ns: base_ns,
                p95_offset_ns: base_ns,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 1000,
                effective_mtu: 1420,
                attr_gen16: 0,
                indep_rtt_us: 20_000,
            }];
            let ws = rt1.maybe_build_metric_lsa(
                &cfg1,
                &entries,
                4,
                1,
                &mut lsa_seq,
                base_caps,
                t,
                t * 1000,
                &mut limiter,
                t == 15,
            );
            if let Some(w) = ws.into_iter().next() {
                last_wire = w;
            }
        }
        assert!(!last_wire.is_empty());
        let (hdr, payload, _) = veer_common::parse_v3_header(&last_wire).unwrap();
        let dec = veer_common::decode_metric_lsa_payload(&hdr, payload).unwrap();
        assert_eq!(dec.entries[0].baseline_slope_ns_per_s, 20_000);

        // A 30 ms baseline step is a delay change, not clock drift. It must advertise a fresh
        // anchor with zero slope instead of making receivers extrapolate the step for 600 s.
        let step_entry = EdgeLsaEntry {
            peer_id: dec.entries[0].peer_id,
            flags: u16::from(dec.entries[0].flags),
            peer_epoch: dec.entries[0].peer_epoch,
            raw_offset_ns: 40_000_000,
            baseline_offset_ns: 40_000_000,
            p95_offset_ns: 40_000_000,
            jitter_us: dec.entries[0].jitter_us,
            loss_long_ppm: dec.entries[0].loss_long_ppm,
            loss_short_ppm: dec.entries[0].loss_short_ppm,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: dec.entries[0].indep_rtt_us,
        };
        let step_wire = rt1
            .maybe_build_metric_lsa(
                &cfg1,
                &[step_entry],
                4,
                1,
                &mut lsa_seq,
                base_caps,
                20,
                20_000,
                &mut limiter,
                true,
            )
            .into_iter()
            .next()
            .unwrap();
        let (step_hdr, step_payload, _) = veer_common::parse_v3_header(&step_wire).unwrap();
        let step_dec = veer_common::decode_metric_lsa_payload(&step_hdr, step_payload).unwrap();
        assert_eq!(step_dec.entries[0].baseline_slope_ns_per_s, 0);

        // Receiver stores MetricLsa with slope=20_000 ns/s at t=15s; 10s later at t=25s,
        // `all_entries_extrapolated` predicts `10_100_000 + 20_000 * 10 = 10_300_000 ns`.
        let mut rx_db = LsaDb::new(10);
        let synth = veer_common::EdgeLsaPacket {
            origin: NodeId::new(1).unwrap(),
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: dec.seq as u64,
            frag_idx: 0,
            frag_cnt: 0,
            caps: base_caps | LSA_CAP_V3_READY,
            entries: vec![EdgeLsaEntry {
                peer_id: NodeId::new(2).unwrap(),
                flags: 2,
                peer_epoch: 1,
                raw_offset_ns: dec.entries[0].raw_offset_ns,
                baseline_offset_ns: dec.entries[0].baseline_offset_ns,
                p95_offset_ns: dec.entries[0].p95_offset_ns,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                capacity_mbps_x10: 1000,
                residual_mbps_x10: 1000,
                effective_mtu: 1420,
                attr_gen16: 0,
                indep_rtt_us: 20_000,
            }],
        };
        rx_db.accept_detailed_with_meta(
            synth,
            15_000_000_000,
            90_000_000_000,
            vec![dec.entries[0].baseline_slope_ns_per_s],
        );
        let (_, _, ext) = rx_db
            .all_entries_extrapolated(25_000_000_000)
            .next()
            .unwrap();
        assert_eq!(ext.baseline_offset_ns, 10_300_000);
        assert_eq!(ext.raw_offset_ns, 10_300_000);
        assert_eq!(ext.p95_offset_ns, 10_300_000);
    }

    #[test]
    fn drift_slope_ignores_steps_and_peer_restarts() {
        let limit = i64::from(veer_common::limits::MAX_BASELINE_SLOPE_NS_PER_S);
        let anchor = advance_baseline_sample(None, 10_000_000, 7, 100);
        assert_eq!(anchor.slope_ns_per_s, 0);
        let drifting = advance_baseline_sample(Some(anchor), 10_100_000, 7, 105);
        assert_eq!(drifting.slope_ns_per_s, 20_000);
        // Between anchors the slope is held.
        let held = advance_baseline_sample(Some(drifting), 10_120_000, 7, 106);
        assert_eq!((held.mono_s, held.slope_ns_per_s), (105, 20_000));

        for sign in [1, -1] {
            let at_limit = drifting.baseline_ns + sign * limit * 5;
            let kept = advance_baseline_sample(Some(drifting), at_limit, 7, 110);
            assert_eq!(i64::from(kept.slope_ns_per_s), sign * limit);
            // Up to 5 % over is the limit itself: `dt` counts whole seconds.
            let near = advance_baseline_sample(Some(drifting), at_limit + sign * limit / 4, 7, 110);
            assert_eq!(i64::from(near.slope_ns_per_s), sign * limit);
            let over = at_limit + sign * (limit / 4 + 5);
            let step = advance_baseline_sample(Some(drifting), over, 7, 110);
            assert_eq!(step.slope_ns_per_s, 0);
            assert_eq!((step.baseline_ns, step.mono_s), (over, 110));
        }

        // After a long gap the rate limit alone would pass a path step as drift.
        let late = advance_baseline_sample(Some(drifting), 40_100_000, 7, 205);
        assert_eq!((late.slope_ns_per_s, late.mono_s), (0, 205));

        // A new peer epoch re-anchors at once, without waiting for the 5 s window.
        let reboot = advance_baseline_sample(Some(drifting), 10_100_100, 8, 106);
        assert_eq!((reboot.slope_ns_per_s, reboot.mono_s), (0, 106));
        assert_eq!(reboot.peer_epoch, 8);
    }

    /// A node 1 runtime that has negotiated `veer/v3`, with `adjacencies` peers from id 2 up.
    fn v3_origin(adjacencies: u16) -> (IdentityRuntime, AgentConfig) {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32])];
        let mut rt = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let rt2 = mk_id_rt(2, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let mut toml = String::from(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        );
        for p in 2..2 + adjacencies {
            toml.push_str(&format!(
                "[[probe.adjacencies]]\npeer_id = {p}\npeer_name = \"p{p}\"\niface = \"wg{p}\"\nlocal_addr = \"10.98.0.1\"\nremote_addr = \"10.98.1.2\"\nconfigured_mtu = 1420\ncapacity_mbps = 100.0\n"
            ));
        }
        let cfg = AgentConfig::from_toml_str(&toml).unwrap();
        let mut lsa_db = LsaDb::new(10);
        lsa_db.accept(
            veer_common::EdgeLsaPacket {
                origin: NodeId::new(2).unwrap(),
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 1,
                caps: rt2.effective_lsa_caps(LSA_CAP_FLEX_ALGO),
                entries: vec![],
            },
            1_000_000_000,
        );
        rt.tick_e3_negotiation(&lsa_db, 1);
        rt.tick_e3_negotiation(&lsa_db, 6);
        assert_eq!(rt.active_epoch(), ActiveWireEpoch::V3);
        (rt, cfg)
    }

    fn healthy_entry(peer: u16) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(peer).unwrap(),
            flags: veer_common::LSA_FLAG_MTU_VERIFIED,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }
    }

    fn build_structure(
        rt: &mut IdentityRuntime,
        cfg: &AgentConfig,
        entries: &[EdgeLsaEntry],
        attr_gen16: u16,
        mono_s: u64,
    ) -> Option<(StructureLsaPacket, Vec<u8>)> {
        rt.maybe_build_structure_lsa(
            cfg,
            entries,
            attr_gen16,
            4,
            1,
            LSA_CAP_FLEX_ALGO,
            mono_s,
            mono_s as i64 * 1_000_000_000,
        )
    }

    #[test]
    fn structure_lsa_floods_only_for_fields_receivers_read() {
        let (mut rt, cfg) = v3_origin(1);
        let mut e = healthy_entry(2);
        assert!(build_structure(&mut rt, &cfg, &[e], 0, 10).is_some());

        e.flags |= veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
        assert!(build_structure(&mut rt, &cfg, &[e], 0, 11).is_none());
        e.flags = veer_common::LSA_FLAG_MTU_VERIFIED;
        assert!(build_structure(&mut rt, &cfg, &[e], 0, 12).is_none());

        e.flags = 0;
        let (pkt, _) = build_structure(&mut rt, &cfg, &[e], 0, 13).unwrap();
        assert_eq!(pkt.entries[0].flags, 0);
        assert!(pkt.entries[0].transports.is_empty());
        e.capacity_mbps_x10 = 500;
        assert!(build_structure(&mut rt, &cfg, &[e], 0, 14).is_some());
        assert!(build_structure(&mut rt, &cfg, &[e], 3, 15).is_some());
    }

    #[test]
    fn recovered_adjacency_alone_gets_a_damped_csnp() {
        let (mut rt, cfg) = v3_origin(2);
        let peers = [NodeId::new(2).unwrap(), NodeId::new(3).unwrap()];
        let up = [healthy_entry(2), healthy_entry(3)];
        let mut down = up;
        down[0].flags |= veer_common::LSA_FLAG_LINK_DOWN;
        let sent = |rt: &mut IdentityRuntime, mono_s: u64| {
            rt.maybe_build_periodic_csnps(&peers, 1, LSA_CAP_FLEX_ALGO, mono_s)
                .iter()
                .map(|(peer, _)| peer.get())
                .collect::<Vec<_>>()
        };

        build_structure(&mut rt, &cfg, &up, 0, 10).unwrap();
        assert_eq!(sent(&mut rt, 10), [2, 3]);

        build_structure(&mut rt, &cfg, &down, 0, 11);
        assert!(sent(&mut rt, 11).is_empty());
        // A peer with no probe snapshot this tick has not recovered.
        build_structure(&mut rt, &cfg, &[], 0, 12);
        assert!(sent(&mut rt, 12).is_empty());

        build_structure(&mut rt, &cfg, &up, 0, 13);
        assert_eq!(sent(&mut rt, 13), [2]);
        assert!(sent(&mut rt, 14).is_empty());

        // A second recovery inside the floor waits for it instead of being dropped.
        build_structure(&mut rt, &cfg, &down, 0, 15);
        build_structure(&mut rt, &cfg, &up, 0, 16);
        assert!(sent(&mut rt, 16).is_empty());
        assert!(sent(&mut rt, 22).is_empty());
        assert_eq!(sent(&mut rt, 23), [2]);

        // Down again before the floor passes: nothing is owed until it recovers.
        build_structure(&mut rt, &cfg, &down, 0, 24);
        build_structure(&mut rt, &cfg, &up, 0, 25);
        build_structure(&mut rt, &cfg, &down, 0, 26);
        assert!(sent(&mut rt, 33).is_empty());

        // The periodic round keeps its own schedule.
        assert!(sent(&mut rt, 39).is_empty());
        assert_eq!(sent(&mut rt, 40), [2, 3]);
    }

    #[test]
    fn structure_lsa_at_full_adjacency_count_fits_the_tunnel_mtu() {
        let (mut rt, cfg) = v3_origin(MAX_STRUCTURE_ADJS as u16 + 1);
        let (pkt, wire) = build_structure(&mut rt, &cfg, &[], 0, 10).unwrap();
        assert_eq!(pkt.entries.len(), MAX_STRUCTURE_ADJS);
        // 1280-byte minimum MTU less the IPv4 and UDP headers.
        assert!(wire.len() <= 1280 - 28, "{} bytes", wire.len());
    }

    #[test]
    fn local_boot_epoch_bump_drops_drift_anchors() {
        let (mut rt, _) = v3_origin(1);
        rt.last_baseline_sample.insert(
            NodeId::new(2).unwrap(),
            advance_baseline_sample(None, 10_000_000, 1, 100),
        );
        rt.on_local_boot_epoch_bump();
        assert!(rt.last_baseline_sample.is_empty());
    }

    /// Verifies that in `V3`, p2p probes toward peers marked `legacy-v2` (and peers currently
    /// speaking `v2` probes) stay on `veer/v2` so rejoining `v0.5` nodes receive probes and
    /// immediately originate their `v2` `EdgeLsa` to trigger cluster-wide `V3 -> V2` revert.
    #[test]
    fn v3_sends_v2_probes_to_legacy_and_rejoining_v2_peers() {
        let admin_seed = [0xA1; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let n1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let n2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let n3 = NodeIdentity::from_seed([0x33; 32]).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&n1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&n2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 3,
                    ed25519_pk: encode_hex(&n3.ed25519_pk()),
                    roles: vec!["legacy-v2".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(1).unwrap(), &n1)
            .expect("verify registry");
        let mut rt = IdentityRuntime::disabled(NodeId::new(1).unwrap());
        rt.mode = IdentityMode::Enforce;
        rt.wire_epoch_cfg = WireEpochMode::Auto;
        rt.node_identity = Some(n1);
        rt.registry = Some(vr);
        rt.epoch_ctl = WireEpochController::new(1);
        // Drive epoch_ctl to V3.
        assert_eq!(
            rt.epoch_ctl.evaluate(
                IdentityMode::Enforce,
                WireEpochMode::Auto,
                true,
                true,
                true,
                1
            ),
            None
        );
        assert_eq!(
            rt.epoch_ctl.evaluate(
                IdentityMode::Enforce,
                WireEpochMode::Auto,
                true,
                true,
                true,
                2
            ),
            Some(ActiveWireEpoch::V3)
        );
        let psk = [0x5Au8; 32];
        let key1 = veer_common::derive_node_key(&psk, NodeId::new(1).unwrap());
        let v2_probe = veer_common::encode_probe_with_key(
            &veer_common::ProbePacket {
                src: NodeId::new(1).unwrap(),
                dst: NodeId::new(2).unwrap(),
                flags: 0,
                boot_epoch: 10,
                seq: 1,
                tx_mono_raw_ns: 1000,
                active_tx_id: 0,
                probe_tx_id: 0,
                echo_peer_epoch: 0,
                echo_seq: 0,
                echo_dwell_ns: 0,
            },
            &key1,
        )
        .unwrap();
        // Normal v3 node (n2) gets wrapped as v3.
        let w2 = rt.wrap_origin_probe_v2(NodeId::new(2).unwrap(), &v2_probe, 0, 0);
        assert_eq!(w2[0], PROTOCOL_VERSION_V3);
        // Legacy-v2 node (n3) stays unwrapped as v2 so n3 can hear probes and emit v2 EdgeLsa.
        let w3 = rt.wrap_origin_probe_v2(NodeId::new(3).unwrap(), &v2_probe, 0, 0);
        assert_ne!(w3[0], PROTOCOL_VERSION_V3);
        assert_eq!(w3.as_ref(), &v2_probe[..]);
    }

    /// The sender stretches its cadence only toward a peer this says yes for, so it has to agree
    /// with the frame that actually leaves.
    #[test]
    fn probe_wraps_v3_agrees_with_the_wrapped_frame() {
        let seeds = [(1, [1; 32]), (2, [2; 32]), (3, [3; 32]), (4, [4; 32])];
        let mut rt = mk_id_rt(1, &seeds, IdentityMode::Enforce, WireEpochMode::Auto);
        let node = |id| NodeId::new(id).unwrap();
        let admin_seed = [0xEE; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: seeds
                .iter()
                .map(|&(nid, s)| RegistryNodeRecord {
                    node_id: nid,
                    ed25519_pk: encode_hex(&NodeIdentity::from_seed(s).unwrap().ed25519_pk()),
                    roles: vec![if nid == 3 { "legacy-v2" } else { "node" }.into()],
                    revoked: false,
                })
                .collect(),
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let me = NodeIdentity::from_seed([1; 32]).unwrap();
        rt.registry = Some(
            VerifiedRegistry::build(&reg, &admin.ed25519_pk(), node(1), &me).expect("registry"),
        );
        rt.v2_probe_peers.insert(node(4));
        let v2_probe = veer_common::encode_probe_with_key(
            &veer_common::ProbePacket {
                src: node(1),
                dst: node(2),
                flags: 0,
                boot_epoch: 10,
                seq: 1,
                tx_mono_raw_ns: 1000,
                active_tx_id: 0,
                probe_tx_id: 0,
                echo_peer_epoch: 0,
                echo_seq: 0,
                echo_dwell_ns: 0,
            },
            &[7; 32],
        )
        .unwrap();
        let version = |rt: &IdentityRuntime, peer: u16| {
            rt.wrap_origin_p2p_v2(node(peer), v2_probe.to_vec(), 0, 1)[0]
        };

        // Still on the v2 wire: nothing is wrapped, whoever the peer is.
        assert!(!rt.probe_wraps_v3(node(2)));
        assert_ne!(version(&rt, 2), PROTOCOL_VERSION_V3);

        rt.epoch_ctl = WireEpochController::new(1);
        for t in [1, 2] {
            rt.epoch_ctl.evaluate(
                IdentityMode::Enforce,
                WireEpochMode::Auto,
                true,
                true,
                true,
                t,
            );
        }
        // Normal peer, legacy-v2 role, peer still probing in v2, peer without a pair key.
        for (peer, wrapped) in [(2, true), (3, false), (4, false), (9, false)] {
            assert_eq!(rt.probe_wraps_v3(node(peer)), wrapped, "peer {peer}");
            assert_eq!(
                version(&rt, peer) == PROTOCOL_VERSION_V3,
                wrapped,
                "frame to peer {peer}"
            );
        }
    }

    fn write_test_key(path: &Path, seed: [u8; 32]) {
        std::fs::write(path, encode_hex(&seed)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// W5 #6: SIGHUP hot-reload accepts strictly higher generations, treats identical same-gen
    /// reloads as ok no-ops, rejects generation rollback or same-gen mutation, and enforces the
    /// persisted anti-rollback floor across daemon restart.
    #[test]
    fn sighup_reload_rejects_generation_rollback() {
        let uniq = format!(
            "veer-sighup-rb-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let seed1 = [0x11; 32];
        let seed2 = [0x22; 32];
        let id1 = NodeIdentity::from_seed(seed1).unwrap();
        let id2 = NodeIdentity::from_seed(seed2).unwrap();
        let key1_path = dir.join("n1.key");
        let reg_path = dir.join("registry.toml");
        let state_path = dir.join("registry.generation");
        write_test_key(&key1_path, seed1);

        let write_reg = |gen_val: u64, role2: &str| {
            let mut reg = MeshRegistry {
                generation: gen_val,
                admin_sig: String::new(),
                nodes: vec![
                    RegistryNodeRecord {
                        node_id: 1,
                        ed25519_pk: encode_hex(&id1.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: false,
                    },
                    RegistryNodeRecord {
                        node_id: 2,
                        ed25519_pk: encode_hex(&id2.ed25519_pk()),
                        roles: vec![role2.into()],
                        revoked: false,
                    },
                ],
            };
            reg.sign_with_admin(admin_seed).unwrap();
            std::fs::write(&reg_path, reg.to_toml_string().unwrap()).unwrap();
        };

        write_reg(2, "node");
        let mut cfg = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        cfg.identity.mode = IdentityMode::Enforce;
        cfg.identity.node_key_path = key1_path.to_string_lossy().into_owned();
        cfg.identity.registry_path = reg_path.to_string_lossy().into_owned();
        cfg.identity.registry_state_path = state_path.to_string_lossy().into_owned();
        cfg.identity.mesh_admin_pk = encode_hex(&admin.ed25519_pk());

        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(rt.registry_generation(), 2);
        assert_eq!(
            veer_common::read_persisted_registry_generation(&state_path).unwrap(),
            Some(2)
        );
        // Enforce without any legacy-v2 node is on v3 from the first frame and stays there while alone.
        assert_eq!(rt.active_epoch(), ActiveWireEpoch::V3);
        assert_eq!(rt.tick_e3_negotiation(&LsaDb::new(10), 1), None);
        assert_eq!(rt.active_epoch(), ActiveWireEpoch::V3);

        // 1) Identical generation=2 reload is an idempotent no-op.
        let r_noop = rt.reload_registry().unwrap();
        assert!(!r_noop.changed);
        assert_eq!(r_noop.generation, 2);
        assert_eq!(rt.registry_reloads_ok, 1);

        // 2) Same generation=2 with mutated content is rejected as rollback/equivocation.
        write_reg(2, "core");
        assert!(rt.reload_registry().is_err());
        assert_eq!(rt.registry_reloads_rollback_rejected, 1);

        // 3) Upgrade to generation=3 succeeds and updates persisted floor.
        write_reg(3, "core");
        let r_up = rt.reload_registry().unwrap();
        assert!(r_up.changed);
        assert_eq!(r_up.generation, 3);
        assert_eq!(rt.registry_generation(), 3);
        assert_eq!(
            veer_common::read_persisted_registry_generation(&state_path).unwrap(),
            Some(3)
        );
        assert_eq!(rt.registry_reloads_ok, 2);

        // 4) Rollback to generation=2 on SIGHUP is rejected; active registry stays at gen 3!
        write_reg(2, "node");
        assert!(rt.reload_registry().is_err());
        assert_eq!(rt.registry_generation(), 3);
        assert_eq!(rt.registry_reloads_rollback_rejected, 2);

        // 5) Restarting with generation=2 on disk against persisted floor 3 is a hard startup error!
        assert!(IdentityRuntime::load_from_config(&cfg).is_err());

        // 6) Corrupted signature increments invalid counter and preserves gen 3.
        std::fs::write(&reg_path, "generation = 4\nadmin_sig = \"bad\"\n").unwrap();
        assert!(rt.reload_registry().is_err());
        assert_eq!(rt.registry_reloads_invalid, 1);
        assert_eq!(rt.registry_generation(), 3);

        // 7) With a legacy-v2 node in the registry the epoch is negotiated, starting on v2.
        write_reg(4, "legacy-v2");
        assert_eq!(
            IdentityRuntime::load_from_config(&cfg)
                .unwrap()
                .active_epoch(),
            ActiveWireEpoch::V2
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// W5 #6: Revoking a node via SIGHUP immediately purges its pair MAC key, StructureDb entry,
    /// verify limiter bucket, ingress damper state, and v3_seen latch, and rejects subsequent frames.
    #[test]
    fn reload_revocation_purges_state() {
        let uniq = format!(
            "veer-sighup-rev-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0xBB; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let seed1 = [0x11; 32];
        let seed2 = [0x22; 32];
        let id1 = NodeIdentity::from_seed(seed1).unwrap();
        let id2 = NodeIdentity::from_seed(seed2).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let key1_path = dir.join("n1.key");
        let reg_path = dir.join("registry.toml");
        let state_path = dir.join("registry.generation");
        write_test_key(&key1_path, seed1);

        let write_reg = |gen_val: u64, n2_revoked: bool| {
            let mut reg = MeshRegistry {
                generation: gen_val,
                admin_sig: String::new(),
                nodes: vec![
                    RegistryNodeRecord {
                        node_id: 1,
                        ed25519_pk: encode_hex(&id1.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: false,
                    },
                    RegistryNodeRecord {
                        node_id: 2,
                        ed25519_pk: encode_hex(&id2.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: n2_revoked,
                    },
                ],
            };
            reg.sign_with_admin(admin_seed).unwrap();
            std::fs::write(&reg_path, reg.to_toml_string().unwrap()).unwrap();
        };

        write_reg(1, false);
        let mut cfg = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        cfg.identity.mode = IdentityMode::Enforce;
        cfg.identity.node_key_path = key1_path.to_string_lossy().into_owned();
        cfg.identity.registry_path = reg_path.to_string_lossy().into_owned();
        cfg.identity.registry_state_path = state_path.to_string_lossy().into_owned();
        cfg.identity.mesh_admin_pk = encode_hex(&admin.ed25519_pk());

        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert!(rt.registry.as_ref().unwrap().pair_mac_key(n2).is_some());

        // Populate state for n2 across StructureDb, v3_seen, csnp_hw, verify_limiter, ingress_damper.
        let sp2 = StructureLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 10,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        let wire2 = encode_v3_structure_lsa(&sp2, &id2).unwrap();
        assert!(rt
            .structure_db
            .accept(sp2.clone(), wire2.clone(), 1_000_000_000));
        rt.v3_seen.insert(n2, 10);
        rt.accept_csnp_seq(n2, 10, 5);
        rt.verify_limiter.allow(n2, 1_000_000_000);
        rt.ingress_damper.record_bad_sig(n2, n2, 1_000_000_000);
        assert!(rt.structure_db.get(n2).is_some());

        // Revoke n2 in generation 2 and reload!
        write_reg(2, true);
        let res = rt.reload_registry().unwrap();
        assert!(res.changed);
        assert_eq!(res.generation, 2);
        assert_eq!(res.newly_revoked, vec![n2]);
        assert!(rt.registry.as_ref().unwrap().pair_mac_key(n2).is_none());
        assert!(rt.structure_db.get(n2).is_none());
        assert!(!rt.v3_seen.contains_key(&n2));
        assert!(!rt.csnp_hw.contains_key(&n2));

        // Subsequent signed frame from revoked n2 is rejected as Revoked!
        let psk = [0x42; 32];
        let mut kc = NodeKeyCache::new();
        let lsa_db = LsaDb::new(10);
        let flex_rt = FlexAlgoRuntime::new(&cfg);
        let edge_tx_db = EdgeTransportDb::new(10);
        let wg_nat = WgNatRuntime::new(&cfg);
        let sp2_new = StructureLsaPacket { seq: 2, ..sp2 };
        let wire2_new = encode_v3_structure_lsa(&sp2_new, &id2).unwrap();
        assert!(matches!(
            rt.decode_rx_frame(
                n2,
                &wire2_new,
                2_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt.counters.revoked, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Gate W1 P1-5 & P2-5: key rotation purges StructureDb/highest_seen/v3_seen so a compromised
    /// old key flooding boot_epoch=u64::MAX cannot lock out its rotated replacement, and startup
    /// rejects same-generation differing canonical content via persisted BLAKE3 hash.
    #[test]
    fn reload_key_rotation_purges_replay_state_and_startup_checks_hash() {
        let dir = std::env::temp_dir().join(format!(
            "veer-rot-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let seed1 = [0x11; 32];
        let id1 = NodeIdentity::from_seed(seed1).unwrap();
        let id2_old = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let id2_new = NodeIdentity::from_seed([0x23; 32]).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let key1_path = dir.join("node1.key");
        let reg_path = dir.join("registry.toml");
        let state_path = dir.join("registry.generation");
        write_test_key(&key1_path, seed1);

        let write_reg = |gen: u64, pk2: &[u8; 32]| {
            let mut reg = MeshRegistry {
                generation: gen,
                admin_sig: String::new(),
                nodes: vec![
                    RegistryNodeRecord {
                        node_id: 1,
                        ed25519_pk: encode_hex(&id1.ed25519_pk()),
                        roles: vec!["node".into()],
                        revoked: false,
                    },
                    RegistryNodeRecord {
                        node_id: 2,
                        ed25519_pk: encode_hex(pk2),
                        roles: vec!["node".into()],
                        revoked: false,
                    },
                ],
            };
            reg.sign_with_admin(admin_seed).unwrap();
            std::fs::write(&reg_path, reg.to_toml_string().unwrap()).unwrap();
        };
        write_reg(1, &id2_old.ed25519_pk());

        let mut cfg = AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-rot"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .unwrap();
        cfg.identity.mode = IdentityMode::Enforce;
        cfg.identity.node_key_path = key1_path.to_string_lossy().into_owned();
        cfg.identity.registry_path = reg_path.to_string_lossy().into_owned();
        cfg.identity.registry_state_path = state_path.to_string_lossy().into_owned();
        cfg.identity.mesh_admin_pk = encode_hex(&admin.ed25519_pk());

        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        // Compromised old key floods boot_epoch = u64::MAX.
        let poisoned = StructureLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: u64::MAX,
            seq: u32::MAX,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        let wire_poison = encode_v3_structure_lsa(&poisoned, &id2_old).unwrap();
        assert!(rt.structure_db.accept(poisoned, wire_poison, 1_000_000_000));
        rt.v3_seen.insert(n2, u64::MAX);

        // Same generation with rotated key must be rejected on restart (P2-5 hash check).
        write_reg(1, &id2_new.ed25519_pk());
        assert!(IdentityRuntime::load_from_config(&cfg).is_err());

        // Bumped generation 2 rotates n2's key and purges replay/StructureDb state (P1-5).
        let old_key = rt.registry.as_ref().unwrap().pair_mac_key(n2).unwrap();
        write_reg(2, &id2_new.ed25519_pk());
        let res = rt.reload_registry().unwrap();
        assert!(res.changed);
        assert_eq!(res.key_rotated, vec![n2]);
        let new_key = rt.registry.as_ref().unwrap().pair_mac_key(n2).unwrap();
        assert_ne!(
            new_key, old_key,
            "rotated peer must not reuse the cached pair key"
        );
        assert_eq!(res.purged_nodes(), vec![n2]);
        assert!(!rt.structure_db.would_reject_stale_or_dup(n2, 1, 1));
        assert!(!rt.v3_seen.contains_key(&n2));

        // Fresh StructureLsa signed by n2's rotated key with normal boot_epoch=1 is accepted!
        let fresh = StructureLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 1,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        let wire_fresh = encode_v3_structure_lsa(&fresh, &id2_new).unwrap();
        let psk = [0x42; 32];
        let mut kc = NodeKeyCache::new();
        let lsa_db = LsaDb::new(10);
        let flex_rt = FlexAlgoRuntime::new(&cfg);
        let edge_tx_db = EdgeTransportDb::new(10);
        let wg_nat = WgNatRuntime::new(&cfg);
        assert!(matches!(
            rt.decode_rx_frame(
                n2,
                &wire_fresh,
                2_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureLsa(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Wave 2 PR 6: 0-byte PQ pair-MAC tries `{k_pq_cur, k_pq_prev, k_classic}` in order and
    /// preserves seamless dual-key verification across consecutive `veer-pqk/1` rotations.
    #[test]
    fn pair_mac_pq_dual_key_window() {
        let dir = std::env::temp_dir().join(format!("veer-pq-mac-win-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0x61; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x62; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x63; 32]).unwrap();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let mk_rt = |my: NodeId, seed_b: u8| {
            let kp = dir.join(format!("n{}.key", my.get()));
            let rp = dir.join(format!("n{}.reg", my.get()));
            let sp = dir.join(format!("n{}.state", my.get()));
            std::fs::write(&kp, encode_hex(&[seed_b; 32])).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600));
            }
            std::fs::write(&rp, reg.to_toml_string().unwrap()).unwrap();
            let mut cfg = AgentConfig::from_toml_str(&format!(
                "[probe]\nnode_id = {}\nnode_name = \"n{}\"\nnetns = \"srv6-lab-pqm\"\nmetrics_bind = \"127.0.0.1:19186\"\npsk_hex = \"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n",
                my.get(), my.get()
            ))
            .unwrap();
            cfg.identity.mode = IdentityMode::Enforce;
            cfg.identity.node_key_path = kp.to_string_lossy().into_owned();
            cfg.identity.registry_path = rp.to_string_lossy().into_owned();
            cfg.identity.registry_state_path = sp.to_string_lossy().into_owned();
            cfg.identity.mesh_admin_pk = encode_hex(&admin.ed25519_pk());
            (IdentityRuntime::load_from_config(&cfg).unwrap(), cfg)
        };
        let (mut rt1, cfg1) = mk_rt(n1, 0x62);
        let (mut rt2, _cfg2) = mk_rt(n2, 0x63);
        let psk = [0x42; 32];
        let mut kc = NodeKeyCache::new();
        let lsa_db = LsaDb::new(10);
        let flex_rt = FlexAlgoRuntime::new(&cfg1);
        let edge_tx_db = EdgeTransportDb::new(10);
        let wg_nat = WgNatRuntime::new(&cfg1);

        // Rotation #1 commits S_e_1 on both nodes; sender switches to k_pq_1 (0 extra wire bytes).
        let s_e_1 = [0x11; 32];
        rt1.sync_pq_peer(n2, 1, Some(&s_e_1), None, false);
        rt2.sync_pq_peer(n1, 1, Some(&s_e_1), None, false);
        let ack_e1 = rt2
            .build_structure_ack_wire(n1, 100, n1, 100, 1, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &ack_e1,
                1_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.pq_cur, 1);

        // Rotation #2 commits S_e_2 on rt1 BEFORE rt2 processes M4 (rt2 still transmits under S_e_1!).
        let s_e_2 = [0x22; 32];
        rt1.sync_pq_peer(n2, 2, Some(&s_e_2), Some(&s_e_1), false);
        let inflight_e1 = rt2
            .build_structure_ack_wire(n1, 100, n1, 100, 2, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &inflight_e1,
                2_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(
            rt1.pair_mac_counters.pq_prev, 1,
            "in-flight old PQ key must verify under pq_prev"
        );

        // Now rt2 finishes rotation #2 and transmits under S_e_2 -> verifies under pq_cur.
        rt2.sync_pq_peer(n1, 2, Some(&s_e_2), Some(&s_e_1), false);
        let ack_e2 = rt2
            .build_structure_ack_wire(n1, 100, n1, 100, 3, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &ack_e2,
                3_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.pq_cur, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Wave 2 PR 6: `k_classic` latches off after first `k_pq`-verified frame, re-enables on
    /// authenticated peer `boot_epoch` advance (single-side restart) or `degraded_zero`, and
    /// upgrades back to `k_pq` once the next rotation commits.
    #[test]
    fn pair_mac_classic_latch_epoch_reset() {
        let dir = std::env::temp_dir().join(format!("veer-pq-mac-latch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0x71; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x72; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x73; 32]).unwrap();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let mk_rt = |my: NodeId, seed_b: u8| {
            let kp = dir.join(format!("n{}.key", my.get()));
            let rp = dir.join(format!("n{}.reg", my.get()));
            let sp = dir.join(format!("n{}.state", my.get()));
            std::fs::write(&kp, encode_hex(&[seed_b; 32])).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600));
            }
            std::fs::write(&rp, reg.to_toml_string().unwrap()).unwrap();
            let mut cfg = AgentConfig::from_toml_str(&format!(
                "[probe]\nnode_id = {}\nnode_name = \"n{}\"\nnetns = \"srv6-lab-pql\"\nmetrics_bind = \"127.0.0.1:19186\"\npsk_hex = \"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n",
                my.get(), my.get()
            ))
            .unwrap();
            cfg.identity.mode = IdentityMode::Enforce;
            cfg.identity.node_key_path = kp.to_string_lossy().into_owned();
            cfg.identity.registry_path = rp.to_string_lossy().into_owned();
            cfg.identity.registry_state_path = sp.to_string_lossy().into_owned();
            cfg.identity.mesh_admin_pk = encode_hex(&admin.ed25519_pk());
            (IdentityRuntime::load_from_config(&cfg).unwrap(), cfg)
        };
        let (mut rt1, cfg1) = mk_rt(n1, 0x72);
        let (mut rt2, _cfg2) = mk_rt(n2, 0x73);
        let psk = [0x42; 32];
        let mut kc = NodeKeyCache::new();
        let lsa_db = LsaDb::new(10);
        let flex_rt = FlexAlgoRuntime::new(&cfg1);
        let edge_tx_db = EdgeTransportDb::new(10);
        let wg_nat = WgNatRuntime::new(&cfg1);

        // 1) Before PQ rotation, classic frames verify cleanly.
        let classic_pre = rt2
            .build_structure_ack_wire(n1, 100, n1, 100, 1, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &classic_pre,
                1_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.classic, 1);

        // 2) Commit PQ rotation #1 -> first PQ frame latches `k_classic` OFF.
        let s_e_1 = [0x33; 32];
        rt1.sync_pq_peer(n2, 1, Some(&s_e_1), None, false);
        rt2.sync_pq_peer(n1, 1, Some(&s_e_1), None, false);
        let pq_frame = rt2
            .build_structure_ack_wire(n1, 100, n1, 100, 2, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &pq_frame,
                2_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.pq_cur, 1);

        // Classic-key frame from n2 MUST now be rejected while latched off!
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &classic_pre,
                3_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::Rejected
        ));

        // 3) Single-side restart on n2 -> fresh Ed25519 flooded StructureLsa with boot_epoch=200.
        let (mut rt2_restarted, _) = mk_rt(n2, 0x73);
        let flood_restart = StructureLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 200,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        let wire_flood = encode_v3_structure_lsa(&flood_restart, &id2).unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &wire_flood,
                4_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureLsa(_)
        ));
        // Re-syncing stale gen=1 must NOT re-enable old S_e_1!
        rt1.sync_pq_peer(n2, 1, Some(&s_e_1), None, false);

        // Both directions now work under k_classic with zero stall!
        let classic_post = rt2_restarted
            .build_structure_ack_wire(n1, 200, n1, 100, 1, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &classic_post,
                5_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.classic, 2);
        let reply_from_rt1 = rt1
            .build_structure_ack_wire(n2, 100, n2, 200, 1, 0)
            .unwrap();
        assert!(matches!(
            rt2_restarted.decode_rx_frame(
                n1,
                &reply_from_rt1,
                5_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));

        // 4) Next PQ rotation (gen=2, S_e_2) upgrades both sides back to k_pq and re-latches!
        let s_e_2 = [0x44; 32];
        rt1.sync_pq_peer(n2, 2, Some(&s_e_2), Some(&s_e_1), false);
        rt2_restarted.sync_pq_peer(n1, 1, Some(&s_e_2), None, false);
        let pq_after = rt2_restarted
            .build_structure_ack_wire(n1, 200, n1, 100, 2, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &pq_after,
                6_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.pq_cur, 2);
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &classic_post,
                7_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::Rejected
        ));

        // 5) Gate W2 Re-Audit P1-5 & N1: `degraded_zero` (150s split or live wg ifindex reset)
        //    unlatches `k_classic` for RX while KEEPING `k_pq_cur` for BOTH TX and RX so healthy
        //    transports 2..4 keep communicating in BOTH directions with a peer still latched to PQ!
        rt1.sync_pq_peer_full(
            n2,
            2,
            Some(&s_e_2),
            200,
            Some(&s_e_1),
            100,
            None,
            0,
            true,
            8_000_000_000,
        );
        // Classic frame from a rebooted peer is accepted immediately on degraded rt1:
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &classic_post,
                8_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.classic, 3);
        // Untouched peer (rt2_restarted, still latched on PQ!) <-> degraded rt1 works in BOTH directions!
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &pq_after,
                10_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        let from_degraded_min = rt1
            .build_structure_ack_wire(n2, 100, n2, 200, 9, 0)
            .unwrap();
        assert!(matches!(
            rt2_restarted.decode_rx_frame(
                n1,
                &from_degraded_min,
                10_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt2_restarted.pair_mac_counters.pq_cur, 1);

        // 6) Gate W2 P1-4: key negotiated under peer epoch=300 MUST NOT be dropped when epoch=300 flood arrives!
        let s_e_3 = [0x55; 32];
        rt1.sync_pq_peer_full(
            n2,
            3,
            Some(&s_e_3),
            300,
            None,
            0,
            None,
            0,
            false,
            11_000_000_000,
        );
        rt2_restarted.sync_pq_peer_full(
            n1,
            2,
            Some(&s_e_3),
            100,
            None,
            0,
            None,
            0,
            false,
            11_000_000_000,
        );
        let flood_ep300 = StructureLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 300,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        let wire_flood_300 = encode_v3_structure_lsa(&flood_ep300, &id2).unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &wire_flood_300,
                12_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureLsa(_)
        ));
        let pq_ep300 = rt2_restarted
            .build_structure_ack_wire(n1, 300, n1, 100, 10, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &pq_ep300,
                13_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.pair_mac_counters.pq_cur, 4);

        // 7) Gate W2 P1-5: M4 lost -> min exposes pending S_e as receive-only key -> zero bad_sig!
        let s_e_4 = [0x66; 32];
        rt1.sync_pq_peer_full(
            n2,
            3,
            Some(&s_e_3),
            300,
            None,
            0,
            Some(&s_e_4),
            300,
            false,
            14_000_000_000,
        );
        rt2_restarted.sync_pq_peer_full(
            n1,
            3,
            Some(&s_e_4),
            100,
            Some(&s_e_3),
            100,
            None,
            0,
            false,
            14_000_000_000,
        );
        let max_new_before_m4 = rt2_restarted
            .build_structure_ack_wire(n1, 300, n1, 100, 11, 0)
            .unwrap();
        let bad_before = rt1.counters.bad_sig;
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &max_new_before_m4,
                15_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(
            rt1.counters.bad_sig, bad_before,
            "lost M4 must cause 0 bad_sig via rx_pending"
        );

        // 8) Gate W2 P1-4: local boot_epoch bump resets local PQ keys cleanly to classic!
        rt1.on_local_boot_epoch_bump();
        let classic_after_local_bump = rt2_restarted
            .registry
            .as_ref()
            .unwrap()
            .pair_mac_key(n1)
            .unwrap();
        let mut raw_classic_pkt = StructureAckPacket {
            src: n2,
            dst: n1,
            boot_epoch: 300,
            seq: 99,
            acked_origin: n1,
            acked_boot_epoch: 101,
            acked_seq: 1,
        };
        let wire_classic =
            encode_v3_structure_ack(&raw_classic_pkt, CAP16_V3, &classic_after_local_bump).unwrap();
        raw_classic_pkt.seq = 100;
        let _ = raw_classic_pkt;
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &wire_classic,
                16_000_000_000,
                &psk,
                &mut kc,
                &lsa_db,
                &flex_rt,
                &edge_tx_db,
                &wg_nat
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cap16_end_dx2_only_when_verified() {
        let n1 = NodeId::new(1).unwrap();
        let mut rt_off = IdentityRuntime::disabled(n1);
        // 1. Not v3 ready -> bit 6 must stay 0 even if local_end_dx2_ready and kernel verified.
        rt_off.stage0_end_dx2_verified = true;
        rt_off.set_local_end_dx2_ready(true);
        assert_eq!(rt_off.local_caps16(0) & CAP16_END_DX2, 0);

        // 2. Active v3-ready runtime (Enforce + Auto + identity & registry loaded).
        let mut rt = mk_id_rt(
            1,
            &[(1, [0x11; 32])],
            IdentityMode::Enforce,
            WireEpochMode::Auto,
        );
        assert!(rt.is_v3_ready());

        // 2a. Unverified kernel -> bit 6 MUST stay 0.
        rt.stage0_end_dx2_verified = false;
        rt.set_local_end_dx2_ready(true);
        assert_eq!(rt.local_caps16(0) & CAP16_END_DX2, 0);

        // 2b. Verified kernel (6.12 / 7.0) but local DX2 routes NOT verified -> bit 6 MUST stay 0.
        rt.stage0_end_dx2_verified = stage0_end_dx2_verified_for_kernel("6.12.117+deb13-amd64");
        assert!(rt.stage0_end_dx2_verified);
        assert!(stage0_end_dx2_verified_for_kernel("7.0.14-34-pve"));
        assert!(!stage0_end_dx2_verified_for_kernel("6.8.0-49-generic"));
        rt.set_local_end_dx2_ready(false);
        assert_eq!(rt.local_caps16(0) & CAP16_END_DX2, 0);

        // 2c. All gates hold (v3 ready + verified kernel + local DX2 verified) -> bit 6 SET!
        rt.set_local_end_dx2_ready(true);
        assert_ne!(rt.local_caps16(0) & CAP16_END_DX2, 0);

        // 2d. Gate W4 P1-4 / P2-13: Querying remote peer's CAP16_END_DX2 does NOT require local bit 6
        // (e.g. Simulate mode or local AC outage still accurately sees remote egress readiness).
        rt.epoch_ctl = WireEpochController::new(1);
        let _ = rt.epoch_ctl.evaluate(
            IdentityMode::Enforce,
            WireEpochMode::Auto,
            true,
            true,
            true,
            1,
        );
        let _ = rt.epoch_ctl.evaluate(
            IdentityMode::Enforce,
            WireEpochMode::Auto,
            true,
            true,
            true,
            2,
        );
        assert_eq!(rt.active_epoch(), ActiveWireEpoch::V3);
        let n7 = NodeId::new(7).unwrap();
        rt.set_local_end_dx2_ready(false);
        rt.structure_db.accept(
            StructureLsaPacket {
                origin: n7,
                ttl: 8,
                boot_epoch: 100,
                seq: 1,
                caps16: CAP16_V3 | CAP16_END_DX2,
                attr_gen16: 1,
                refresh_hint_30s: 0,
                entries: Vec::new(),
            },
            Vec::new(),
            1_000_000_000,
        );
        assert!(
            rt.node_supports_caps16(n7, 0, CAP16_END_DX2),
            "remote CAP16_END_DX2 must not depend on local node's own bit 6"
        );
        assert!(!rt.node_supports_caps16(n1, 0, CAP16_END_DX2));
    }

    #[test]
    fn usid_max_containers_default_2_mesh_gate() {
        // Default AgentConfig now sets usid_max_containers = 2 (Wave 5 PR 11).
        let raw = r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let cfg = AgentConfig::from_toml_str(raw).unwrap();
        assert_eq!(
            cfg.usid_max_containers, 2,
            "v0.7 default usid_max_containers must be 2"
        );

        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut rt = mk_id_rt(
            1,
            &[(1, [0x11; 32]), (2, [0x22; 32])],
            IdentityMode::Enforce,
            WireEpochMode::Auto,
        );
        rt.epoch_ctl = WireEpochController::starting_in_v3(5);
        rt.usid_max_containers = cfg.usid_max_containers;
        rt.stage0_mc_verified = true;
        // Bit 5 defaults ON when stage0_mc_verified holds.
        assert_ne!(rt.local_caps16(0) & CAP16_MULTI_CONTAINER, 0);

        // Unverified kernel keeps bit 5 OFF even with default usid_max_containers = 2.
        rt.stage0_mc_verified = false;
        assert_eq!(rt.local_caps16(0) & CAP16_MULTI_CONTAINER, 0);

        // Re-verify kernel and accept v0.7 peer StructureLsa with bit 5 -> mesh gate activates c=2!
        rt.stage0_mc_verified = true;
        rt.structure_db.accept(
            StructureLsaPacket {
                origin: n2,
                ttl: 8,
                boot_epoch: 100,
                seq: 1,
                caps16: CAP16_V3 | CAP16_MULTI_CONTAINER,
                attr_gen16: 1,
                refresh_hint_30s: 0,
                entries: Vec::new(),
            },
            Vec::new(),
            1_000_000_000,
        );
        assert!(rt.all_nodes_support_caps16(&[n1, n2], 0, CAP16_MULTI_CONTAINER));
    }

    #[test]
    fn v06_peer_keeps_single_container() {
        let n1 = NodeId::new(1).unwrap();
        let n2_v06 = NodeId::new(2).unwrap();
        let n3_v07 = NodeId::new(3).unwrap();
        let mut rt = mk_id_rt(
            1,
            &[(1, [0x11; 32]), (2, [0x22; 32]), (3, [0x33; 32])],
            IdentityMode::Enforce,
            WireEpochMode::Auto,
        );
        rt.epoch_ctl = WireEpochController::starting_in_v3(5);
        rt.usid_max_containers = 2;
        rt.stage0_mc_verified = true;

        // Node 3 is v0.7 (advertises CAP16_MULTI_CONTAINER); Node 2 is v0.6 (default c=1, bit 5 = 0).
        rt.structure_db.accept(
            StructureLsaPacket {
                origin: n3_v07,
                ttl: 8,
                boot_epoch: 100,
                seq: 1,
                caps16: CAP16_V3 | CAP16_MULTI_CONTAINER | CAP16_FAD_SEMANTICS_2,
                attr_gen16: 1,
                refresh_hint_30s: 0,
                entries: Vec::new(),
            },
            Vec::new(),
            1_000_000_000,
        );
        rt.structure_db.accept(
            StructureLsaPacket {
                origin: n2_v06,
                ttl: 8,
                boot_epoch: 100,
                seq: 1,
                caps16: CAP16_V3 | CAP16_FAD_SEMANTICS_2, // bit 5 (CAP16_MULTI_CONTAINER) is 0!
                attr_gen16: 1,
                refresh_hint_30s: 0,
                entries: Vec::new(),
            },
            Vec::new(),
            1_000_000_000,
        );
        // Any single v0.6 peer keeps the entire mesh at c = 1!
        assert!(
            !rt.all_nodes_support_caps16(&[n1, n2_v06, n3_v07], 0, CAP16_MULTI_CONTAINER),
            "v0.6 peer lacking CAP16_MULTI_CONTAINER must keep whole mesh at c = 1"
        );
        // Once node 2 upgrades and advertises bit 5, the mesh activates c = 2.
        rt.structure_db.accept(
            StructureLsaPacket {
                origin: n2_v06,
                ttl: 8,
                boot_epoch: 100,
                seq: 2,
                caps16: CAP16_V3 | CAP16_MULTI_CONTAINER | CAP16_FAD_SEMANTICS_2,
                attr_gen16: 1,
                refresh_hint_30s: 0,
                entries: Vec::new(),
            },
            Vec::new(),
            2_000_000_000,
        );
        assert!(rt.all_nodes_support_caps16(&[n1, n2_v06, n3_v07], 0, CAP16_MULTI_CONTAINER));
    }

    #[test]
    fn v06_startup_hold_interop_no_false_bad_sig_or_probe_blackout() {
        // Real MX-N10-v07 regression: v0.7 Enforce starts on V3 (v3_entered_at_ns = i64::MIN),
        // while v0.6 starts on V2 for 3 * lsa_ttl_s and replies reactively with v3 StructureAck
        // to v0.7's StructureLsa while still sending v2 Probes and v2 EdgeLsas (with V3_READY).
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut rt1 = mk_id_rt(
            1,
            &[(1, [0x11; 32]), (2, [0x22; 32])],
            IdentityMode::Enforce,
            WireEpochMode::Auto,
        );
        let mut rt2_v06 = mk_id_rt(
            2,
            &[(1, [0x11; 32]), (2, [0x22; 32])],
            IdentityMode::Enforce,
            WireEpochMode::Auto,
        );
        rt1.epoch_ctl = WireEpochController::starting_in_v3(5);
        rt1.v3_entered_at_ns = Some(i64::MIN);
        rt1.v06_hold_grace_ns = 15_000_000_000; // hold_s (5) + 10 s

        let raw_cfg = r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let cfg1 = AgentConfig::from_toml_str(raw_cfg).unwrap();
        let psk = [0x5Au8; 32];
        let k2 = veer_common::derive_node_key(&psk, n2);
        let mut kc1 = NodeKeyCache::default();
        let lsa_db1 = LsaDb::new(10);
        let flex_rt1 = FlexAlgoRuntime::new(&cfg1);
        let edge_tx_db1 = EdgeTransportDb::new(10);
        let wg_nat1 = WgNatRuntime::new(&cfg1);

        // 1) v0.6 peer in V2 sends reactive v3 StructureAck in response to rt1's StructureLsa.
        let ack = rt2_v06
            .build_structure_ack_wire(n1, 500, n1, 100, 1, 0)
            .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &ack,
                1_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::StructureAck(_)
        ));
        assert_eq!(rt1.counters.bad_sig, 0);

        // 2) v0.6 peer in V2 sends a v2 Probe at boot_epoch 500: MUST be accepted (StructureAck
        //    did NOT prematurely latch v3_seen!). The receive path records n2 in v2_probe_peers.
        let v2_probe = veer_common::encode_probe_with_key(
            &veer_common::ProbePacket {
                src: n2,
                dst: n1,
                flags: 0,
                boot_epoch: 500,
                seq: 1,
                tx_mono_raw_ns: 1000,
                active_tx_id: 0,
                probe_tx_id: 0,
                echo_peer_epoch: 0,
                echo_seq: 0,
                echo_dwell_ns: 0,
            },
            &k2,
        )
        .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v2_probe,
                2_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Ok { is_v3: false, .. }
        ));
        rt1.note_v2_probe_peer(n2);
        assert!(rt1.v2_probe_peers.contains(&n2));
        assert_eq!(rt1.counters.bad_sig, 0);

        // 3) v0.6 peer in V2 sends v2 EdgeLsa WITH LSA_CAP_V3_READY during its startup hold:
        //    MUST be rejected (never poisons LsaDb), WITHOUT incrementing bad_sig.
        let entry = EdgeLsaEntry {
            peer_id: n1,
            flags: 2,
            peer_epoch: 100,
            raw_offset_ns: 5_000_000,
            baseline_offset_ns: 5_000_000,
            p95_offset_ns: 5_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 1000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 10_000,
        };
        let v2_lsa_v3ready = encode_edge_lsa_fragments_with_caps(
            n2,
            4,
            500,
            1,
            LSA_CAP_V3_READY,
            std::slice::from_ref(&entry),
            &k2,
        )
        .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v2_lsa_v3ready[0],
                3_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(
            rt1.counters.bad_sig, 0,
            "unlatched v0.6 V3_READY EdgeLsa within hold must not increment bad_sig"
        );

        // 4) Forged v2 EdgeLsa WITHOUT LSA_CAP_V3_READY immediately increments bad_sig.
        let v2_lsa_downgrade = encode_edge_lsa_fragments_with_caps(
            n2,
            4,
            500,
            2,
            0,
            std::slice::from_ref(&entry),
            &k2,
        )
        .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v2_lsa_downgrade[0],
                4_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt1.counters.bad_sig, 1);

        // 5) After v06_hold_grace_ns expires (t=20s > 3s + 15s), even V3_READY v2 EdgeLsa increments bad_sig,
        //    and bumping boot_epoch cannot reset the grace window.
        let v2_lsa_late = encode_edge_lsa_fragments_with_caps(
            n2,
            4,
            501,
            3,
            LSA_CAP_V3_READY,
            std::slice::from_ref(&entry),
            &k2,
        )
        .unwrap();
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v2_lsa_late[0],
                20_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt1.counters.bad_sig, 2);

        // 6) Once v0.6 upgrades to V3 and sends a v3 Probe, v3_seen latches and v2_probe_peers clears.
        rt2_v06.epoch_ctl = WireEpochController::starting_in_v3(5);
        let v3_probe = rt2_v06.wrap_origin_p2p_v2(n1, v2_probe.to_vec(), 0, 0);
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v3_probe,
                21_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Ok { is_v3: true, .. }
        ));
        assert!(!rt1.v2_probe_peers.contains(&n2));
        // Now latched v2 probe at boot_epoch 500 is rejected and increments bad_sig.
        assert!(matches!(
            rt1.decode_rx_frame(
                n2,
                &v2_probe,
                22_000_000_000,
                &psk,
                &mut kc1,
                &lsa_db1,
                &flex_rt1,
                &edge_tx_db1,
                &wg_nat1
            ),
            RxDecodeOutcome::Rejected
        ));
        assert_eq!(rt1.counters.bad_sig, 3);
    }

    /// Temp state dir plus an Enforce config for node 5 whose adjacencies are `peers`.
    fn ua_fixture(tag: &str) -> (std::path::PathBuf, impl Fn(&[u16]) -> AgentConfig) {
        let dir = std::env::temp_dir().join(format!(
            "veer-ua-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let admin_seed = [0xCC; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let seed = [0x55; 32];
        let key = dir.join("n5.key");
        write_test_key(&key, seed);
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![RegistryNodeRecord {
                node_id: 5,
                ed25519_pk: encode_hex(&NodeIdentity::from_seed(seed).unwrap().ed25519_pk()),
                roles: vec!["node".into()],
                revoked: false,
            }],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let reg_path = dir.join("registry.toml");
        std::fs::write(&reg_path, reg.to_toml_string().unwrap()).unwrap();
        let state_path = dir.join("registry.generation");
        let admin_pk = encode_hex(&admin.ed25519_pk());
        let mk = move |peers: &[u16]| {
            let mut toml = String::from(
                r#"
[probe]
node_id = 5
node_name = "n5"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
            );
            for p in peers {
                toml.push_str(&format!(
                    "[[probe.adjacencies]]\npeer_id = {p}\npeer_name = \"p{p}\"\niface = \"wg{p}\"\nlocal_addr = \"10.98.0.1\"\nremote_addr = \"10.98.1.2\"\nconfigured_mtu = 1420\ncapacity_mbps = 100.0\n"
                ));
            }
            let mut cfg = AgentConfig::from_toml_str(&toml).unwrap();
            cfg.identity.mode = IdentityMode::Enforce;
            cfg.identity.node_key_path = key.to_string_lossy().into_owned();
            cfg.identity.registry_path = reg_path.to_string_lossy().into_owned();
            cfg.identity.registry_state_path = state_path.to_string_lossy().into_owned();
            cfg.identity.mesh_admin_pk = admin_pk.clone();
            cfg
        };
        (dir, mk)
    }

    fn local_slot(rt: &mut IdentityRuntime, cfg: &AgentConfig, peer: u16) -> Option<u16> {
        rt.build_ua_table(cfg, 10);
        rt.ua_alloc.slot_for(NodeId::new(peer).unwrap())
    }

    #[test]
    fn ua_bindings_persist_across_identity_runtime_reload() {
        let (dir, mk) = ua_fixture("persist");
        let state = dir.join("registry.generation.ua");

        let cfg = mk(&[0x1001]);
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(local_slot(&mut rt, &cfg, 0x1001), Some(0xE001));
        assert!(state.is_file());

        // Restart with a colliding lower NodeId added: the sticky binding survives, both in the
        // local table and in the advertised StructureLsa.
        let cfg = mk(&[1, 0x1001]);
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        let (pkt, _) = rt
            .maybe_build_structure_lsa(&cfg, &[], 0, 4, 1, 0, 10, 10_000_000_000)
            .unwrap();
        let slot = |peer: u16| {
            pkt.entries
                .iter()
                .find(|e| e.peer_id.get() == peer)
                .map(|e| e.ua_sid)
        };
        assert_eq!(slot(0x1001), Some(0xE001));
        assert_eq!(slot(1), Some(0xE000));

        // Restart with 0x1001 withdrawn: its slot is held against a colliding newcomer.
        let cfg = mk(&[1, 0x2001]);
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(local_slot(&mut rt, &cfg, 0x2001), Some(0xE002));
        let cfg = mk(&[1, 0x2001, 0x3001]);
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(
            local_slot(&mut rt, &cfg, 0x3001),
            Some(0xE003),
            "0xE001 is still held"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ua_state_corrupt_or_unwritable_is_non_fatal() {
        let (dir, mk) = ua_fixture("bad");
        let state = dir.join("registry.generation.ua");
        let cfg = mk(&[0x1001]);

        for junk in [&b"not a state file"[..], &[0xFF, 0xFE][..]] {
            std::fs::write(&state, junk).unwrap();
            let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
            assert_eq!(local_slot(&mut rt, &cfg, 0x1001), Some(0xE001));
            // Overwritten on the first binding change.
            assert!(std::fs::read_to_string(&state)
                .unwrap()
                .starts_with("veer-ua-v1 5\n"));
        }

        std::fs::remove_file(&state).unwrap();
        std::fs::create_dir(&state).unwrap();
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(local_slot(&mut rt, &cfg, 0x1001), Some(0xE001));
        assert!(state.is_dir());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ua_state_not_written_when_identity_off() {
        let (dir, mk) = ua_fixture("off");
        let mut cfg = mk(&[2]);
        cfg.identity.mode = IdentityMode::Off;
        let mut rt = IdentityRuntime::load_from_config(&cfg).unwrap();
        assert_eq!(local_slot(&mut rt, &cfg, 2), Some(0xE002));
        assert!(!dir.join("registry.generation.ua").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
