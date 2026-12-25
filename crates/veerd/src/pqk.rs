// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native `veer-pqk/1` Hybrid Post-Quantum WireGuard PSK Rotator (`v0.7.0` Wave 2 PR 5).
//!
//! Combines FIPS 203 ML-KEM-768 (`ml-kem = "=0.3.7"`, pure Rust, zero C deps) with ephemeral
//! X25519 DH, Ed25519 authentication via `NodeIdentity` + `VerifiedRegistry`, and two-phase
//! commit over an isolated UDP port (`wg_pq_port`) inside the WireGuard tunnel.
//!
//! Invariants:
//! - S6: PSKs, `S_e`, ephemeral secrets, and the `{K_prev, K_cur}` ladder exist ONLY in RAM,
//!   zeroized on drop, and never appear in `Debug`, logs, events, metrics, `/v1/*`, or `wg_state_path`.
//! - S7: `veerd --rollback` freezes rotation and never writes a PSK.
//! - PQ0-3: Both Linux `6.12 LTS` and `7.0` keep responder `WGPEER_A_LAST_HANDSHAKE_TIME` frozen
//!   under PSK mismatch, so both `min` and `max` sides use monotonic `tv_sec_frozen_135s`.

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{array::Array, DecapsulationKey, EncapsulationKey, MlKem768, Seed as MlKemSeed, B32};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use veer_common::{
    ct_eq_32, encode_pqk_fragments, parse_wg_key_32, pqk_compute_m3_confirm,
    pqk_compute_m4_confirm, pqk_derive_confirm_key, pqk_derive_epoch_secret, pqk_derive_wg_psk,
    pqk_hash_m1, pqk_signing_input, pqk_transcript_hash, verify_ed25519_sig, x25519_diffie_hellman,
    x25519_public_from_secret, AgentConfig, NodeId, NodeIdentity, PqkAckBody, PqkCommitBody,
    PqkHeader, PqkInitBody, PqkMsgType, PqkReassembler, PqkRespBody, RegistryLookup,
    VerifiedRegistry, MLKEM768_CT_LEN, MLKEM768_EK_LEN, PQK_ACK_INSTALLED, PQK_ACK_NACK,
    PQK_FLAG_DRAIN, PQK_M1_BODY_LEN, PQK_M2_BODY_LEN, PQK_SIG_LEN,
};
use veer_dataplane::{PskSecret, WgDeviceInfo, WgNetlinkClient};
use zeroize::{Zeroize, Zeroizing};

/// Commit deadline after `T_hs`: 65 s (leaves 55 s margin before WireGuard `REKEY_AFTER_TIME = 120 s`).
pub(crate) const PQK_COMMIT_DEADLINE_NS: u64 = 65_000_000_000;
/// M1 retransmit interval while waiting for M2 (2 s) and M1 timeout (12 s).
const PQK_M1_RETX_NS: u64 = 2_000_000_000;
const PQK_M1_TIMEOUT_NS: u64 = 12_000_000_000;
/// M3 retransmit interval while waiting for M4 (1 s).
const PQK_M3_RETX_NS: u64 = 1_000_000_000;
/// Max side holds uncommitted `PSK_next` for at most 70 s.
const PQK_MAX_HOLD_TIMEOUT_NS: u64 = 70_000_000_000;
/// Anti-deadlock ladder thresholds (monotonic time since last `tv_sec` advance while `tx_bytes` grew in last 10 s).
pub(crate) const PQK_STALL_TX_RECENT_NS: u64 = 10_000_000_000;
pub(crate) const PQK_LADDER_MIN_PREV_NS: u64 = 135_000_000_000;
pub(crate) const PQK_LADDER_MIN_ZERO_NS: u64 = 150_000_000_000;
pub(crate) const PQK_LADDER_MAX_ZERO_NS: u64 = 165_000_000_000;
/// Maximum `GET_DEVICE` polls per second for PQ round-robin (plan Section 4.3).
pub(crate) const PQK_MAX_POLLS_PER_SEC: usize = 16;
/// New M1s (one ML-KEM-768 keygen each) per 1 s tick, so a burst does not stall the reactor.
const PQK_MAX_KEYGEN_PER_TICK: usize = 8;
/// A backlog of every initiating transport must start within this many ticks.
const PQK_MAX_BACKLOG_TICKS: usize = 32;
/// Peer transports from which a process's first rotations are also jittered.
const PQK_JITTER_MIN_PEERS: usize = 32;
const PQK_START_JITTER_NS: u64 = 4_000_000_000;
// The most deferred start still leaves a full M1 timeout before the commit deadline.
const _: () = assert!(
    PQK_START_JITTER_NS + PQK_MAX_BACKLOG_TICKS as u64 * 1_000_000_000 + PQK_M1_TIMEOUT_NS
        < PQK_COMMIT_DEADLINE_NS
);

/// Exceeds `PQK_MAX_KEYGEN_PER_TICK` only above 256 initiating transports, where a fixed cap
/// would let the queue outlast the commit deadline.
fn keygen_cap(initiating: usize) -> usize {
    initiating
        .div_ceil(PQK_MAX_BACKLOG_TICKS)
        .max(PQK_MAX_KEYGEN_PER_TICK)
}

/// SplitMix64 finalizer over the transport identity. Spreads load only, not security sensitive.
fn start_jitter_ns(my_id: NodeId, peer_id: NodeId, tx_id: u8) -> u64 {
    let mut z = (u64::from(my_id.get()) << 32 | u64::from(peer_id.get()) << 8 | u64::from(tx_id))
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) % PQK_START_JITTER_NS
}

/// Trait abstracting WireGuard Generic Netlink operations for deterministic simulation testing.
pub(crate) trait WgPskOps {
    fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String>;
    fn set_peer_psk(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        psk: &PskSecret,
    ) -> Result<(), String>;
    fn verify_peer_psk(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        expected: &PskSecret,
    ) -> Result<bool, String>;
    fn peer_psk_is_zero(&mut self, ifname: &str, pubkey: &[u8; 32]) -> Result<bool, String>;
}

impl WgPskOps for WgNetlinkClient {
    fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
        WgNetlinkClient::get_device(self, ifname)
    }

    fn set_peer_psk(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        psk: &PskSecret,
    ) -> Result<(), String> {
        WgNetlinkClient::set_peer_psk(self, ifname, pubkey, psk)
    }

    fn verify_peer_psk(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        expected: &PskSecret,
    ) -> Result<bool, String> {
        WgNetlinkClient::verify_peer_psk(self, ifname, pubkey, expected)
    }

    fn peer_psk_is_zero(&mut self, ifname: &str, pubkey: &[u8; 32]) -> Result<bool, String> {
        WgNetlinkClient::peer_psk_is_zero(self, ifname, pubkey)
    }
}

/// Optional fault-injection knobs compiled ONLY under `--features fault-inject` (`VEER_FI_PQK`).
/// Syntax: comma-separated tokens such as `drop=M3,delay_install_ms=3000,nack`.
#[derive(Debug, Clone, Default)]
pub(crate) struct PqkFaultConfig {
    pub drop_m1: bool,
    pub drop_m2: bool,
    pub drop_m3: bool,
    pub drop_m4: bool,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub drop_once_m4: bool,
    pub force_nack: bool,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub delay_install_ms: u64,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub rotate_interval_s: u64,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub bypass_m1_ratelimit: bool,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub commit_deadline_s: Option<u64>,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub ladder_prev_s: Option<u64>,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub ladder_zero_s: Option<u64>,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub ladder_max_zero_s: Option<u64>,
}

impl PqkFaultConfig {
    #[cfg(feature = "fault-inject")]
    pub(crate) fn from_env() -> Self {
        let Ok(raw) = std::env::var("VEER_FI_PQK") else {
            return Self::default();
        };
        Self::parse(&raw)
    }

    #[cfg(not(feature = "fault-inject"))]
    pub(crate) fn from_env() -> Self {
        Self::default()
    }

    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    pub(crate) fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if tok.eq_ignore_ascii_case("nack") {
                cfg.force_nack = true;
            } else if let Some(v) = tok.strip_prefix("drop=") {
                for m in v.split('|') {
                    match m.trim().to_ascii_uppercase().as_str() {
                        "M1" => cfg.drop_m1 = true,
                        "M2" => cfg.drop_m2 = true,
                        "M3" => cfg.drop_m3 = true,
                        "M4" => cfg.drop_m4 = true,
                        _ => {}
                    }
                }
            } else if let Some(v) = tok.strip_prefix("delay_install_ms=") {
                if let Ok(ms) = v.trim().parse::<u64>() {
                    cfg.delay_install_ms = ms.min(10_000);
                }
            } else if let Some(v) = tok.strip_prefix("drop_once=") {
                if v.trim().eq_ignore_ascii_case("M4") {
                    cfg.drop_once_m4 = true;
                }
            } else if tok.eq_ignore_ascii_case("bypass_m1_ratelimit") {
                cfg.bypass_m1_ratelimit = true;
            } else if let Some(v) = tok.strip_prefix("rotate_interval_s=") {
                if let Ok(s) = v.trim().parse::<u64>() {
                    cfg.rotate_interval_s = s.clamp(1, 3600);
                }
            } else if let Some(v) = tok.strip_prefix("commit_deadline_s=") {
                if let Ok(s) = v.trim().parse::<u64>() {
                    cfg.commit_deadline_s = Some(s.clamp(2, 120));
                }
            } else if let Some(v) = tok.strip_prefix("ladder_prev_s=") {
                if let Ok(s) = v.trim().parse::<u64>() {
                    cfg.ladder_prev_s = Some(s.clamp(2, 600));
                }
            } else if let Some(v) = tok.strip_prefix("ladder_zero_s=") {
                if let Ok(s) = v.trim().parse::<u64>() {
                    cfg.ladder_zero_s = Some(s.clamp(3, 600));
                }
            } else if let Some(v) = tok.strip_prefix("ladder_max_zero_s=") {
                if let Ok(s) = v.trim().parse::<u64>() {
                    cfg.ladder_max_zero_s = Some(s.clamp(4, 600));
                }
            }
        }
        cfg
    }
}

/// Constant-cardinality PQK metrics exported via Prometheus (10 series in PR 5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PqkMetrics {
    pub peers_pq: u64,
    pub peers_degraded_zero: u64,
    pub rot_ok: u64,
    pub rot_nack: u64,
    pub rot_timeout: u64,
    pub rot_bad_auth: u64,
    pub rot_external_writer: u64,
    pub ladder_prev: u64,
    pub ladder_zero: u64,
    pub kem_us_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PqkPeerMode {
    /// Initial state before the first verified PQ rotation commit (not counted as `pq`, Gate W2 P1-7).
    Pending,
    /// Verified PQ-protected after at least one committed M3/M4 rotation.
    Pq,
    /// Ladder fell back to all-zero PSK (or interface re-created); observable via `state="degraded_zero"`.
    DegradedZero,
    /// External writer (e.g. Rosenpass) modified kernel PSK to a non-zero key; rotation halted for safety.
    ExternalWriterHalted,
    /// `wg_pq_drain` committed all-zero PSK cleanly on both sides; rotation halted.
    Drained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqkRole {
    Min,
    Max,
}

/// Per-peer M1 rate limiter: burst 2, refill 1 per 10 s (plan Section 2.2).
#[derive(Debug, Clone)]
struct M1RateLimiter {
    /// Scaled by 10_000_000_000 (1 token = 10 s * 1 ns/ns = 1e10).
    tokens: u64,
    last_ns: u64,
}

impl Default for M1RateLimiter {
    fn default() -> Self {
        Self {
            tokens: Self::MAX_TOKENS,
            last_ns: 0,
        }
    }
}

impl M1RateLimiter {
    const ONE_TOKEN: u64 = 10_000_000_000;
    const MAX_TOKENS: u64 = 2 * Self::ONE_TOKEN;

    fn allow(&mut self, now_ns: u64) -> bool {
        if self.last_ns == 0 {
            self.last_ns = now_ns;
        } else {
            let dt = now_ns.saturating_sub(self.last_ns);
            self.tokens = self.tokens.saturating_add(dt).min(Self::MAX_TOKENS);
            self.last_ns = now_ns;
        }
        if self.tokens >= Self::ONE_TOKEN {
            self.tokens -= Self::ONE_TOKEN;
            true
        } else {
            false
        }
    }
}

/// Transient in-flight Min-side state (zeroized automatically on drop).
struct MinInFlightInit {
    session_id: u64,
    rot_seq: u32,
    flags: u8,
    initiated_ns: u64,
    last_tx_ns: u64,
    x25519_sk: Zeroizing<[u8; 32]>,
    mlkem_dk: Box<DecapsulationKey<MlKem768>>,
    m1_body: Vec<u8>,
    m1_frags: Vec<Vec<u8>>,
}

struct MinInFlightCommit {
    session_id: u64,
    rot_seq: u32,
    flags: u8,
    peer_boot_epoch: u64,
    commit_deadline_ns: u64,
    last_tx_ns: u64,
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    m3_not_before_ns: u64,
    k_confirm: Zeroizing<[u8; 32]>,
    pending_s_e: Zeroizing<[u8; 32]>,
    m3_wire: Vec<u8>,
}

/// Boxed secret phases avoid stack copies on `std::mem::replace` (Gate W2 P2-11).
enum MinPhase {
    Idle,
    AwaitingM2(Box<MinInFlightInit>),
    AwaitingM4(Box<MinInFlightCommit>),
}

struct MaxHeldPending {
    session_id: u64,
    rot_seq: u32,
    flags: u8,
    peer_boot_epoch: u64,
    held_at_ns: u64,
    k_confirm: Zeroizing<[u8; 32]>,
    pending_psk: PskSecret,
    pending_s_e: Zeroizing<[u8; 32]>,
    m2_frags: Vec<Vec<u8>>,
    /// Non-blocking fault-injection delayed commit `(m3_hdr, rot_seq, dst, ready_at_ns)`.
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    delayed_commit: Option<(PqkHeader, u32, SocketAddr, u64)>,
}

/// A PSK write that returned `Err` and could not be read back: the kernel may hold either value.
enum UnconfirmedPsk {
    Forward(Box<PskSecret>),
    /// The candidate is the retained `k_prev`.
    Revert,
}

/// Per-`(peer_id, tx_id)` WireGuard PQK state.
/// Deliberately implements custom redacted `Debug` that NEVER exposes key material (Invariant S6).
struct PqkPeerState {
    peer_id: NodeId,
    tx_id: u8,
    iface: String,
    remote_ip: IpAddr,
    wg_pk_remote: [u8; 32],
    wg_pk_local: Option<[u8; 32]>,
    /// Last observed kernel ifindex for `iface` (detects `wg-quick down/up` under running `veerd`, P1-1).
    last_ifindex: Option<u32>,
    role: PqkRole,
    mode: PqkPeerMode,
    rot_seq: u32,
    /// Tracks completed `(session_id, rot_seq)` for dedup-before-crypto.
    last_committed: Option<(u64, u32)>,
    /// Cached M4 reply for `(session_id, rot_seq)` so duplicate M3 replays cached M4 (ok and nack).
    last_m4_cache: Option<(u64, u32, Vec<u8>)>,
    /// Monotonic handshake/traffic observation state (`PQ0-3`: `tv_sec_frozen_135s`).
    last_hs_tv_sec: Option<i64>,
    last_hs_advance_mono_ns: u64,
    last_tx_bytes: u64,
    last_tx_grow_mono_ns: u64,
    /// In-memory PSK ladder (never persisted; boxed to avoid move copies; zeroized on drop).
    k_prev: Option<Box<PskSecret>>,
    k_cur: Option<Box<PskSecret>>,
    /// Must be settled before any external-writer check or ladder write.
    unconfirmed: Option<UnconfirmedPsk>,
    /// Epoch secrets exposed to PR 6 (`veer/v3/pair-mac-pq`, PRIMARY transport only) with signed peer boot_epoch.
    s_e_cur: Option<Zeroizing<[u8; 32]>>,
    s_e_cur_peer_epoch: u64,
    s_e_prev: Option<Zeroizing<[u8; 32]>>,
    s_e_prev_peer_epoch: u64,
    /// Monotonic counter incremented on every non-drain PQ `S_e` commit (drives PR 6 pair-MAC sync).
    s_e_commit_gen: u64,
    /// Last forced rotation timestamp under `--features fault-inject` (`rotate_interval_s`).
    #[cfg_attr(not(any(feature = "fault-inject", test)), allow(dead_code))]
    last_forced_rot_ns: u64,
    /// False until the first rotation completes in this process (skips external-writer check on boot).
    has_rotated_once: bool,
    /// Ladder rungs already stepped during the current stall episode (`0 = none`, `1 = prev`, `2 = zero`).
    ladder_rung_level: u8,
    /// True when a new rotation should start on the next tick (triggered by `tv_sec` change or drain).
    pending_rotation: bool,
    /// Earliest first M1 of this process, set when a rotation is first ready to start.
    rot_not_before_ns: Option<u64>,
    min_phase: MinPhase,
    max_held: Option<Box<MaxHeldPending>>,
    m1_limiter: M1RateLimiter,
}

impl std::fmt::Debug for PqkPeerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqkPeerState")
            .field("peer_id", &self.peer_id)
            .field("tx_id", &self.tx_id)
            .field("iface", &self.iface)
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("rot_seq", &self.rot_seq)
            .field("has_k_cur", &self.k_cur.is_some())
            .field("has_k_prev", &self.k_prev.is_some())
            .field("has_s_e_cur", &self.s_e_cur.is_some())
            .field("ladder_rung_level", &self.ladder_rung_level)
            .finish()
    }
}

/// Snapshot of a peer's PRIMARY transport (`TransportId::PRIMARY`) PQ pair-MAC material (`v0.7.0` PR 6 + Gate W2).
pub(crate) struct PrimaryPairMacState {
    pub peer_id: NodeId,
    pub commit_gen: u64,
    pub s_e_cur: Option<Zeroizing<[u8; 32]>>,
    pub s_e_cur_peer_epoch: u64,
    pub s_e_prev: Option<Zeroizing<[u8; 32]>>,
    pub s_e_prev_peer_epoch: u64,
    /// Receive-only candidate `S_e` held by `min` while `AwaitingM4` so lost M4 drops 0 p2p frames (P1-5).
    pub s_e_rx_pending: Option<Zeroizing<[u8; 32]>>,
    pub s_e_rx_pending_peer_epoch: u64,
    pub degraded_zero: bool,
}

/// Outbound UDP datagram produced by `PqkRuntime` for transmission on the PQK socket.
#[derive(Debug, Clone)]
pub(crate) struct PqkOutbound {
    pub dst: SocketAddr,
    pub bytes: Vec<u8>,
}

/// Writes `psk`; an `Err` counts as success if the kernel is read back holding it, because the
/// post-ACK verification can fail after the write was applied.
fn write_psk<C: WgPskOps>(wg_ops: &mut C, iface: &str, pubkey: &[u8; 32], psk: &PskSecret) -> bool {
    wg_ops.set_peer_psk(iface, pubkey, psk).is_ok()
        || matches!(wg_ops.verify_peer_psk(iface, pubkey, psk), Ok(true))
}

/// Resolves an unconfirmed write against the kernel. Only a value this process tried to write is
/// adopted. Returns `false` while the kernel state is still unknown.
fn settle_unconfirmed<C: WgPskOps>(st: &mut PqkPeerState, wg_ops: &mut C) -> bool {
    let candidate = match &st.unconfirmed {
        None => return true,
        Some(UnconfirmedPsk::Forward(psk)) => Some(&**psk),
        Some(UnconfirmedPsk::Revert) => st.k_prev.as_deref(),
    };
    let applied =
        match candidate.map(|psk| wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, psk)) {
            Some(Err(_)) => return false,
            Some(Ok(applied)) => applied,
            None => false,
        };
    match st.unconfirmed.take() {
        Some(UnconfirmedPsk::Forward(psk)) if applied => {
            let old = st.k_cur.take();
            st.k_prev = old.filter(|_| st.role == PqkRole::Min); // Max keeps no key memory.
            st.k_cur = Some(psk);
            st.has_rotated_once = true;
            st.ladder_rung_level = 0;
        }
        Some(UnconfirmedPsk::Revert) if applied => {
            st.k_cur = st.k_prev.take();
            st.ladder_rung_level = 1;
        }
        _ => {}
    }
    true
}

/// Runtime coordinator for `veer-pqk/1` across all configured WireGuard peer transports.
pub(crate) struct PqkRuntime {
    enabled: bool,
    drain: bool,
    my_id: NodeId,
    pq_port: u16,
    boot_epoch: u64,
    allow_writes: bool,
    peers: BTreeMap<(NodeId, u8), PqkPeerState>,
    /// Allowed `(src_ip -> Vec<(peer_id, tx_id)>)` map enforcing adjacency overlay IP binding.
    ip_to_peer: BTreeMap<IpAddr, NodeId>,
    /// Ordered list of unique WG interfaces for round-robin `<= 16/s` polling.
    poll_ifaces: Vec<String>,
    poll_cursor: usize,
    reassembler: PqkReassembler,
    metrics: PqkMetrics,
    fault: PqkFaultConfig,
    /// Monotonic version bumped ONLY when PRIMARY pair-MAC state changes (zero-copy fast path, P2-19).
    pair_mac_sync_version: u64,
    /// Optional deterministic RNG override for unit/KAT simulation (None in production -> OS CSPRNG).
    #[cfg(test)]
    test_rng_seed: Option<u64>,
}

impl std::fmt::Debug for PqkRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqkRuntime")
            .field("enabled", &self.enabled)
            .field("drain", &self.drain)
            .field("my_id", &self.my_id)
            .field("pq_port", &self.pq_port)
            .field("peers", &self.peers)
            .field("metrics", &self.metrics)
            .finish()
    }
}

impl PqkRuntime {
    pub(crate) fn new(cfg: &AgentConfig, boot_epoch: u64, allow_writes: bool) -> Self {
        let mut peers = BTreeMap::new();
        let mut ip_to_peer = BTreeMap::new();
        let mut uniq_ifaces = BTreeSet::new();
        let enabled = cfg.wg_pq_psk_enabled && cfg.wg_psk_writes() && allow_writes;

        if cfg.wg_pq_psk_enabled {
            for adj in &cfg.probe.adjacencies {
                ip_to_peer.insert(IpAddr::V4(adj.remote_addr), adj.peer_id);
                if let Some(r6) = adj.remote_addr6 {
                    ip_to_peer.insert(IpAddr::V6(r6), adj.peer_id);
                }
                for tx in adj.resolved_transports() {
                    let Some(ref pk_str) = tx.wg_public_key else {
                        continue;
                    };
                    let Ok(wg_pk_remote) = parse_wg_key_32(pk_str) else {
                        continue;
                    };
                    let remote_ip = IpAddr::V4(tx.remote_addr);
                    ip_to_peer.insert(remote_ip, adj.peer_id);
                    if let Some(r6) = tx.remote_addr6 {
                        ip_to_peer.insert(IpAddr::V6(r6), adj.peer_id);
                    }
                    uniq_ifaces.insert(tx.iface.clone());
                    let role = if cfg.probe.node_id < adj.peer_id {
                        PqkRole::Min
                    } else {
                        PqkRole::Max
                    };
                    let tx_id = tx.id.get();
                    peers.insert(
                        (adj.peer_id, tx_id),
                        PqkPeerState {
                            peer_id: adj.peer_id,
                            tx_id,
                            iface: tx.iface,
                            remote_ip,
                            wg_pk_remote,
                            wg_pk_local: None,
                            last_ifindex: None,
                            role,
                            mode: PqkPeerMode::Pending,
                            rot_seq: 0,
                            last_committed: None,
                            last_m4_cache: None,
                            last_hs_tv_sec: None,
                            last_hs_advance_mono_ns: 0,
                            last_tx_bytes: 0,
                            last_tx_grow_mono_ns: 0,
                            k_prev: None,
                            k_cur: None,
                            unconfirmed: None,
                            s_e_cur: None,
                            s_e_cur_peer_epoch: 0,
                            s_e_prev: None,
                            s_e_prev_peer_epoch: 0,
                            s_e_commit_gen: 0,
                            last_forced_rot_ns: 0,
                            has_rotated_once: false,
                            ladder_rung_level: 0,
                            pending_rotation: cfg.wg_pq_drain,
                            rot_not_before_ns: None,
                            min_phase: MinPhase::Idle,
                            max_held: None,
                            m1_limiter: M1RateLimiter::default(),
                        },
                    );
                }
            }
        }

        let mut rt = Self {
            enabled,
            drain: cfg.wg_pq_drain,
            my_id: cfg.probe.node_id,
            pq_port: cfg.wg_pq_port,
            boot_epoch,
            allow_writes,
            peers,
            ip_to_peer,
            poll_ifaces: uniq_ifaces.into_iter().collect(),
            poll_cursor: 0,
            reassembler: PqkReassembler::new(256),
            metrics: PqkMetrics::default(),
            fault: PqkFaultConfig::from_env(),
            pair_mac_sync_version: 0,
            #[cfg(test)]
            test_rng_seed: None,
        };
        rt.refresh_state_gauges();
        rt
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled && !self.peers.is_empty()
    }

    /// Disables PQK completely (e.g. when UDP socket bind fails, Gate W2 P2-10) so the ladder
    /// never mutates kernel PSKs without a working transport and `peers_pq` reports 0.
    pub(crate) fn disable(&mut self) {
        self.enabled = false;
        self.refresh_state_gauges();
    }

    /// Keeps `boot_epoch` in sync with local clock-step / epoch-echo bumps (Gate W2 P1-4).
    pub(crate) fn set_boot_epoch(&mut self, boot_epoch: u64) {
        self.boot_epoch = boot_epoch;
    }

    #[inline]
    pub(crate) fn pair_mac_sync_version(&self) -> u64 {
        self.pair_mac_sync_version
    }

    #[inline]
    fn bump_pair_mac_sync(&mut self) {
        self.pair_mac_sync_version = self.pair_mac_sync_version.wrapping_add(1);
    }

    pub(crate) fn metrics(&self) -> PqkMetrics {
        self.metrics
    }

    /// Returns `(s_e_cur, s_e_prev)` for `peer_id`'s PRIMARY transport (`TransportId::PRIMARY = 1`) for PR 6 PQ pair-MAC.
    #[allow(dead_code)]
    pub(crate) fn primary_epoch_secrets(
        &self,
        peer_id: NodeId,
    ) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        self.peers
            .get(&(peer_id, veer_common::PRIMARY_TRANSPORT_ID))
            .map(|p| {
                (
                    p.s_e_cur.as_deref().copied(),
                    p.s_e_prev.as_deref().copied(),
                )
            })
            .unwrap_or((None, None))
    }

    /// Returns PRIMARY transport (`TransportId::PRIMARY = 1`) PQ pair-MAC sync snapshots for all
    /// configured peers (`v0.7.0` PR 6 + Gate W2 P1-4/P1-5).
    pub(crate) fn primary_pair_mac_states(&self) -> Vec<PrimaryPairMacState> {
        self.peers
            .iter()
            .filter(|(&(_, tx_id), _)| tx_id == veer_common::PRIMARY_TRANSPORT_ID)
            .map(|(&(peer_id, _), p)| {
                let (s_e_rx_pending, s_e_rx_pending_peer_epoch) = match &p.min_phase {
                    MinPhase::AwaitingM4(c) if (c.flags & PQK_FLAG_DRAIN) == 0 => {
                        (Some(Zeroizing::new(*c.pending_s_e)), c.peer_boot_epoch)
                    }
                    _ => (None, 0),
                };
                PrimaryPairMacState {
                    peer_id,
                    commit_gen: p.s_e_commit_gen,
                    s_e_cur: p.s_e_cur.as_deref().copied().map(Zeroizing::new),
                    s_e_cur_peer_epoch: p.s_e_cur_peer_epoch,
                    s_e_prev: p.s_e_prev.as_deref().copied().map(Zeroizing::new),
                    s_e_prev_peer_epoch: p.s_e_prev_peer_epoch,
                    s_e_rx_pending,
                    s_e_rx_pending_peer_epoch,
                    degraded_zero: p.mode == PqkPeerMode::DegradedZero,
                }
            })
            .collect()
    }

    /// Purges all ephemeral secrets, in-flight handshakes, and reassembly slots for `peer_id`
    /// on SIGHUP registry revocation/key rotation (`W5 #6` + Gate W1 P1-5).
    pub(crate) fn purge_peer(&mut self, peer_id: NodeId) {
        self.reassembler.purge_peer(peer_id);
        let mut touched = false;
        for (&(pid, _), st) in &mut self.peers {
            if pid == peer_id {
                st.min_phase = MinPhase::Idle;
                st.max_held = None;
                st.last_m4_cache = None;
                st.last_committed = None;
                st.s_e_cur = None;
                st.s_e_cur_peer_epoch = 0;
                st.s_e_prev = None;
                st.s_e_prev_peer_epoch = 0;
                st.pending_rotation = false;
                st.mode = PqkPeerMode::Pending;
                touched = true;
            }
        }
        if touched {
            self.bump_pair_mac_sync();
        }
        self.refresh_state_gauges();
    }

    fn refresh_state_gauges(&mut self) {
        if !self.enabled {
            self.metrics.peers_pq = 0;
            self.metrics.peers_degraded_zero = 0;
            return;
        }
        let mut pq = 0u64;
        let mut deg = 0u64;
        for st in self.peers.values() {
            match st.mode {
                PqkPeerMode::Pq => pq += 1,
                PqkPeerMode::DegradedZero => deg += 1,
                PqkPeerMode::Pending | PqkPeerMode::ExternalWriterHalted | PqkPeerMode::Drained => {
                }
            }
        }
        self.metrics.peers_pq = pq;
        self.metrics.peers_degraded_zero = deg;
    }

    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), String> {
        #[cfg(test)]
        if let Some(ref mut seed) = self.test_rng_seed {
            for chunk in dst.chunks_mut(8) {
                *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let b = (z ^ (z >> 31)).to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
            return Ok(());
        }
        getrandom::getrandom(dst).map_err(|e| format!("CSPRNG getrandom failed: {e}"))
    }

    fn next_session_id(&mut self) -> Result<u64, String> {
        let mut b = [0u8; 8];
        self.fill_random(&mut b)?;
        Ok(u64::from_be_bytes(b).max(1))
    }

    fn ordered_keys_and_ids(
        &self,
        st: &PqkPeerState,
    ) -> Option<([u8; 32], [u8; 32], NodeId, NodeId)> {
        let local = st.wg_pk_local?;
        match st.role {
            PqkRole::Min => Some((local, st.wg_pk_remote, self.my_id, st.peer_id)),
            PqkRole::Max => Some((st.wg_pk_remote, local, st.peer_id, self.my_id)),
        }
    }

    /// Polls up to `PQK_MAX_POLLS_PER_SEC` (16) WG interfaces round-robin, populating `dev_cache`
    /// so `wg_nat` can reuse the same per-tick kernel observations without extra `GET_DEVICE` calls.
    pub(crate) fn poll_wg_devices<C: WgPskOps>(
        &mut self,
        client: &mut C,
        dev_cache: &mut BTreeMap<String, WgDeviceInfo>,
    ) {
        if !self.is_enabled() || self.poll_ifaces.is_empty() {
            return;
        }
        let budget = self.poll_ifaces.len().min(PQK_MAX_POLLS_PER_SEC);
        for _ in 0..budget {
            let idx = self.poll_cursor % self.poll_ifaces.len();
            self.poll_cursor = (self.poll_cursor + 1) % self.poll_ifaces.len();
            let ifname = &self.poll_ifaces[idx];
            if dev_cache.contains_key(ifname) {
                continue;
            }
            if let Ok(dev) = client.get_device(ifname) {
                dev_cache.insert(ifname.clone(), dev);
            }
        }
    }

    /// Processes a single incoming UDP datagram on `wg_pq_port` following the strict
    /// verification order (Plan Section 2.2):
    /// 1. Magic/version/length; 2. Source IP -> adjacency check; 3. Registry active lookup;
    /// 4. Reassembly; 5. Dedup (incl. cached M4 replay); 6. M1 budget; 7. Ed25519 / K_confirm; 8. KEM.
    pub(crate) fn handle_rx<C: WgPskOps>(
        &mut self,
        src_addr: SocketAddr,
        datagram: &[u8],
        now_ns: u64,
        my_identity: &NodeIdentity,
        registry: &VerifiedRegistry,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        if !self.enabled {
            return Vec::new();
        }
        // 1. Magic, version, length, and fragment bounds.
        let Ok((hdr, frag_payload)) = PqkHeader::decode(datagram) else {
            return Vec::new();
        };
        if hdr.dst != self.my_id {
            return Vec::new();
        }
        // 2. Source IP must map to configured adjacency for `hdr.src`.
        if self.ip_to_peer.get(&src_addr.ip()) != Some(&hdr.src) {
            return Vec::new();
        }
        // 3. Registry lookup BEFORE reassembly or crypto: drop Unknown / Revoked immediately!
        let peer_ed_pk = match registry.lookup(hdr.src) {
            RegistryLookup::Active(e) => e.ed25519_pk,
            RegistryLookup::Unknown | RegistryLookup::Revoked => return Vec::new(),
        };
        let key = (hdr.src, hdr.tx_id);
        if !self.peers.contains_key(&key) {
            return Vec::new();
        }
        // 4. Reassembly (<= 1 slot per (peer, tx_id), 2 s timeout).
        let Ok(Some((full_hdr, full_payload))) = self.reassembler.push(hdr, frag_payload, now_ns)
        else {
            return Vec::new();
        };

        match full_hdr.msg_type {
            PqkMsgType::Init => self.handle_m1(
                key,
                full_hdr,
                &full_payload,
                &peer_ed_pk,
                now_ns,
                my_identity,
            ),
            PqkMsgType::Resp => {
                self.handle_m2(key, full_hdr, &full_payload, &peer_ed_pk, now_ns, wg_ops)
            }
            PqkMsgType::Commit => self.handle_m3(key, full_hdr, &full_payload, now_ns, wg_ops),
            PqkMsgType::Ack => self.handle_m4(key, full_hdr, &full_payload, now_ns, wg_ops),
        }
    }

    fn handle_m1(
        &mut self,
        key: (NodeId, u8),
        hdr: PqkHeader,
        full_payload: &[u8],
        peer_ed_pk: &[u8; 32],
        now_ns: u64,
        my_identity: &NodeIdentity,
    ) -> Vec<PqkOutbound> {
        if self.fault.drop_m1 || full_payload.len() != PQK_M1_BODY_LEN + PQK_SIG_LEN {
            return Vec::new();
        }
        let body_bytes = &full_payload[..PQK_M1_BODY_LEN];
        let sig: [u8; PQK_SIG_LEN] = full_payload[PQK_M1_BODY_LEN..].try_into().unwrap();
        let Ok(init) = PqkInitBody::decode(body_bytes) else {
            return Vec::new();
        };

        let (ordered, remote_ip) = {
            let Some(st) = self.peers.get_mut(&key) else {
                return Vec::new();
            };
            if st.role != PqkRole::Max || st.mode == PqkPeerMode::ExternalWriterHalted {
                return Vec::new();
            }
            if self.drain && (hdr.flags & PQK_FLAG_DRAIN) == 0 {
                // Draining max ignores non-drain rotation requests (Gate W2 P2-7).
                return Vec::new();
            }
            if st.mode == PqkPeerMode::Drained && self.drain {
                return Vec::new();
            }
            // 5. Dedup before crypto!
            if st.last_committed == Some((hdr.session_id, init.rot_seq)) {
                return Vec::new();
            }
            if let Some(ref held) = st.max_held {
                if held.session_id == hdr.session_id && held.rot_seq == init.rot_seq {
                    // Duplicate M1 for the active session: replay cached M2 without re-running crypto!
                    let dst = SocketAddr::new(st.remote_ip, self.pq_port);
                    return held
                        .m2_frags
                        .iter()
                        .map(|b| PqkOutbound {
                            dst,
                            bytes: b.clone(),
                        })
                        .collect();
                }
            }
            // A delayed M1 of an earlier rotation must not displace a newer held session: `min`
            // may already have installed its PSK. Unverified fields, but this only drops a packet.
            // An M1 from before a `boot_epoch` bump is not ordered by `rot_seq` and passes.
            if st.max_held.as_ref().is_some_and(|held| {
                held.peer_boot_epoch == init.boot_epoch && init.rot_seq < held.rot_seq
            }) {
                return Vec::new();
            }
            // 6. Per-peer M1 budget (1 per 10 s, burst 2) BEFORE Ed25519 + KEM.
            #[cfg(any(feature = "fault-inject", test))]
            let bypass_rl = self.fault.bypass_m1_ratelimit;
            #[cfg(not(any(feature = "fault-inject", test)))]
            let bypass_rl = false;
            if !bypass_rl && !st.m1_limiter.allow(now_ns) {
                return Vec::new();
            }
            let Some(local) = st.wg_pk_local else {
                return Vec::new();
            };
            ((st.wg_pk_remote, local, hdr.src, self.my_id), st.remote_ip)
        };

        // 7. Ed25519 verify over canonical_hdr || body || wg_pk_min || wg_pk_max.
        let sign_in = pqk_signing_input(&hdr, body_bytes, &ordered.0, &ordered.1);
        if !verify_ed25519_sig(peer_ed_pk, &sign_in, &sig) {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        }

        // 8. Hybrid ML-KEM-768 Encapsulate + Ephemeral X25519 DH.
        let t0 = Instant::now();
        let ek_arr = Array::from(*init.mlkem768_ek);
        let Ok(ek) = EncapsulationKey::<MlKem768>::new(&ek_arr) else {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        };
        let mut m_raw = Zeroizing::new([0u8; 32]);
        let mut x_sk = Zeroizing::new([0u8; 32]);
        if self.fill_random(&mut *m_raw).is_err() || self.fill_random(&mut *x_sk).is_err() {
            return Vec::new();
        }
        let mut m_b32 = B32::from(*m_raw);
        let (ct_arr, mut ss_mlkem_key) = ek.encapsulate_deterministic(&m_b32);
        m_b32.as_mut_slice().zeroize();
        let mut ss_mlkem = Zeroizing::new([0u8; 32]);
        ss_mlkem.copy_from_slice(ss_mlkem_key.as_ref());
        ss_mlkem_key.as_mut_slice().zeroize();
        let Ok(x_pk_max) = x25519_public_from_secret(&x_sk) else {
            return Vec::new();
        };
        let Ok(mut ss_x25519_raw) = x25519_diffie_hellman(&x_sk, &init.x25519_e) else {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        };
        let ss_x25519 = Zeroizing::new(ss_x25519_raw);
        ss_x25519_raw.zeroize();
        let kem_us = t0.elapsed().as_micros() as u64;
        self.metrics.kem_us_total = self.metrics.kem_us_total.saturating_add(kem_us);

        let mut ct_box = Box::new([0u8; MLKEM768_CT_LEN]);
        ct_box.copy_from_slice(ct_arr.as_ref());
        let resp = PqkRespBody {
            rot_seq: init.rot_seq,
            boot_epoch: self.boot_epoch,
            x25519_e: x_pk_max,
            mlkem768_ct: ct_box,
            h_m1: pqk_hash_m1(body_bytes),
        };
        let resp_body = resp.encode();
        let th = pqk_transcript_hash(
            body_bytes, &resp_body, &ordered.0, &ordered.1, ordered.2, ordered.3,
        );
        let s_e = Zeroizing::new(pqk_derive_epoch_secret(&ss_mlkem, &ss_x25519, &th));
        let psk_next = if (hdr.flags & PQK_FLAG_DRAIN) != 0 {
            PskSecret::zero()
        } else {
            PskSecret::from_bytes(pqk_derive_wg_psk(&s_e))
        };
        let k_confirm = Zeroizing::new(pqk_derive_confirm_key(&s_e));

        let resp_hdr = PqkHeader {
            msg_type: PqkMsgType::Resp,
            frag_idx: 0,
            frag_cnt: 2,
            flags: hdr.flags,
            src: self.my_id,
            dst: hdr.src,
            tx_id: hdr.tx_id,
            session_id: hdr.session_id,
        };
        let resp_sign_in = pqk_signing_input(&resp_hdr, &resp_body, &ordered.0, &ordered.1);
        let resp_sig = my_identity.sign(&resp_sign_in);
        let mut resp_full = Vec::with_capacity(PQK_M2_BODY_LEN + PQK_SIG_LEN);
        resp_full.extend_from_slice(&resp_body);
        resp_full.extend_from_slice(&resp_sig);
        let Ok(m2_frags) = encode_pqk_fragments(resp_hdr, &resp_full) else {
            return Vec::new();
        };

        if let Some(st) = self.peers.get_mut(&key) {
            st.max_held = Some(Box::new(MaxHeldPending {
                session_id: hdr.session_id,
                rot_seq: init.rot_seq,
                flags: hdr.flags,
                peer_boot_epoch: init.boot_epoch,
                held_at_ns: now_ns,
                k_confirm,
                pending_psk: psk_next,
                pending_s_e: s_e,
                m2_frags: m2_frags.clone(),
                delayed_commit: None,
            }));
        }
        if self.fault.drop_m2 {
            return Vec::new();
        }
        let dst = SocketAddr::new(remote_ip, self.pq_port);
        m2_frags
            .into_iter()
            .map(|bytes| PqkOutbound { dst, bytes })
            .collect()
    }

    fn handle_m2<C: WgPskOps>(
        &mut self,
        key: (NodeId, u8),
        hdr: PqkHeader,
        full_payload: &[u8],
        peer_ed_pk: &[u8; 32],
        now_ns: u64,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        if self.fault.drop_m2 || full_payload.len() != PQK_M2_BODY_LEN + PQK_SIG_LEN {
            return Vec::new();
        }
        let body_bytes = &full_payload[..PQK_M2_BODY_LEN];
        let sig: [u8; PQK_SIG_LEN] = full_payload[PQK_M2_BODY_LEN..].try_into().unwrap();
        let Ok(resp) = PqkRespBody::decode(body_bytes) else {
            return Vec::new();
        };

        let Some(st) = self.peers.get(&key) else {
            return Vec::new();
        };
        let Some(ordered) = self.ordered_keys_and_ids(st) else {
            return Vec::new();
        };
        let MinPhase::AwaitingM2(ref inflight) = st.min_phase else {
            return Vec::new();
        };
        if inflight.session_id != hdr.session_id
            || inflight.rot_seq != resp.rot_seq
            || inflight.flags != hdr.flags
        {
            return Vec::new();
        }
        if !ct_eq_32(&resp.h_m1, &pqk_hash_m1(&inflight.m1_body)) {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        }
        let sign_in = pqk_signing_input(&hdr, body_bytes, &ordered.0, &ordered.1);
        if !verify_ed25519_sig(peer_ed_pk, &sign_in, &sig) {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        }

        // Decapsulate ML-KEM-768 + compute X25519 DH!
        let t0 = Instant::now();
        let ct_arr = Array::from(*resp.mlkem768_ct);
        let mut ss_mlkem_key = inflight.mlkem_dk.decapsulate(&ct_arr);
        let mut ss_mlkem = Zeroizing::new([0u8; 32]);
        ss_mlkem.copy_from_slice(ss_mlkem_key.as_ref());
        ss_mlkem_key.as_mut_slice().zeroize();
        let Ok(mut ss_x25519_raw) = x25519_diffie_hellman(&inflight.x25519_sk, &resp.x25519_e)
        else {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        };
        let ss_x25519 = Zeroizing::new(ss_x25519_raw);
        ss_x25519_raw.zeroize();
        let kem_us = t0.elapsed().as_micros() as u64;
        self.metrics.kem_us_total = self.metrics.kem_us_total.saturating_add(kem_us);

        let th = pqk_transcript_hash(
            &inflight.m1_body,
            body_bytes,
            &ordered.0,
            &ordered.1,
            ordered.2,
            ordered.3,
        );
        let s_e = Zeroizing::new(pqk_derive_epoch_secret(&ss_mlkem, &ss_x25519, &th));
        let psk_next = if (hdr.flags & PQK_FLAG_DRAIN) != 0 {
            PskSecret::zero()
        } else {
            PskSecret::from_bytes(pqk_derive_wg_psk(&s_e))
        };
        let k_confirm = Zeroizing::new(pqk_derive_confirm_key(&s_e));

        let st = self.peers.get_mut(&key).unwrap();
        if !self.allow_writes || !settle_unconfirmed(st, wg_ops) {
            st.min_phase = MinPhase::Idle;
            return Vec::new();
        }
        // External-writer check before mutating kernel PSK (skipped on first rotation after restart).
        // Gate W2 P1-1: if kernel PSK is all-zero (interface re-creation under running veerd),
        // treat as local interface reset rather than external writer and proceed cleanly!
        if st.has_rotated_once {
            if let Some(ref cur) = st.k_cur {
                match wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur) {
                    Ok(false) => match wg_ops.peer_psk_is_zero(&st.iface, &st.wg_pk_remote) {
                        Ok(true) => {
                            st.k_cur = None;
                            st.k_prev = None;
                            st.has_rotated_once = false;
                        }
                        Ok(false) => {
                            st.mode = PqkPeerMode::ExternalWriterHalted;
                            st.min_phase = MinPhase::Idle;
                            self.metrics.rot_external_writer =
                                self.metrics.rot_external_writer.saturating_add(1);
                            self.refresh_state_gauges();
                            return Vec::new();
                        }
                        Err(_) => {
                            // Transient Netlink error: abort attempt without halting as external_writer.
                            st.min_phase = MinPhase::Idle;
                            return Vec::new();
                        }
                    },
                    Err(_) => {
                        st.min_phase = MinPhase::Idle;
                        return Vec::new();
                    }
                    Ok(true) => {}
                }
            }
        }
        // Install PSK_next + verify_peer_psk (inside set_peer_psk).
        if !write_psk(wg_ops, &st.iface, &st.wg_pk_remote, &psk_next) {
            st.unconfirmed = Some(UnconfirmedPsk::Forward(Box::new(psk_next)));
            st.min_phase = MinPhase::Idle;
            self.metrics.rot_nack = self.metrics.rot_nack.saturating_add(1);
            return Vec::new();
        }
        // Advance in-memory ladder: {K_prev = old K_cur, K_cur = PSK_next}.
        st.k_prev = st.k_cur.take();
        st.k_cur = Some(Box::new(psk_next));
        st.has_rotated_once = true;
        st.ladder_rung_level = 0;

        let confirm = pqk_compute_m3_confirm(&k_confirm, hdr.session_id, resp.rot_seq, hdr.flags);
        let m3_hdr = PqkHeader {
            msg_type: PqkMsgType::Commit,
            frag_idx: 0,
            frag_cnt: 1,
            flags: hdr.flags,
            src: self.my_id,
            dst: st.peer_id,
            tx_id: st.tx_id,
            session_id: hdr.session_id,
        };
        let m3_body = PqkCommitBody {
            rot_seq: resp.rot_seq,
            confirm,
        }
        .encode();
        let Ok(mut m3_frags) = encode_pqk_fragments(m3_hdr, &m3_body) else {
            st.min_phase = MinPhase::Idle;
            return Vec::new();
        };
        let m3_wire = m3_frags.pop().unwrap();
        let base_hs_ns = if st.last_hs_advance_mono_ns > 0 {
            st.last_hs_advance_mono_ns
        } else {
            now_ns
        };
        #[cfg(any(feature = "fault-inject", test))]
        let commit_window_ns = self
            .fault
            .commit_deadline_s
            .map(|s| s.saturating_mul(1_000_000_000))
            .unwrap_or(PQK_COMMIT_DEADLINE_NS);
        #[cfg(not(any(feature = "fault-inject", test)))]
        let commit_window_ns = PQK_COMMIT_DEADLINE_NS;
        let deadline = if commit_window_ns < PQK_COMMIT_DEADLINE_NS {
            now_ns.saturating_add(commit_window_ns)
        } else {
            base_hs_ns
                .saturating_add(commit_window_ns)
                .max(now_ns.saturating_add(15_000_000_000))
        };
        let dst = SocketAddr::new(st.remote_ip, self.pq_port);
        #[cfg(any(feature = "fault-inject", test))]
        let delay_ns = self.fault.delay_install_ms.saturating_mul(1_000_000);
        #[cfg(not(any(feature = "fault-inject", test)))]
        let delay_ns = 0u64;
        let m3_not_before_ns = now_ns.saturating_add(delay_ns);
        st.min_phase = MinPhase::AwaitingM4(Box::new(MinInFlightCommit {
            session_id: hdr.session_id,
            rot_seq: resp.rot_seq,
            flags: hdr.flags,
            peer_boot_epoch: resp.boot_epoch,
            commit_deadline_ns: deadline,
            last_tx_ns: if delay_ns > 0 { 0 } else { now_ns },
            m3_not_before_ns,
            k_confirm,
            pending_s_e: s_e,
            m3_wire: m3_wire.clone(),
        }));
        // Gate W2 P1-5: expose `pending_s_e` as receive-only candidate immediately when M3 is sent!
        if key.1 == veer_common::PRIMARY_TRANSPORT_ID && (hdr.flags & PQK_FLAG_DRAIN) == 0 {
            self.bump_pair_mac_sync();
        }
        if self.fault.drop_m3 || delay_ns > 0 {
            return Vec::new();
        }
        vec![PqkOutbound {
            dst,
            bytes: m3_wire,
        }]
    }

    fn handle_m3<C: WgPskOps>(
        &mut self,
        key: (NodeId, u8),
        hdr: PqkHeader,
        full_payload: &[u8],
        now_ns: u64,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        if self.fault.drop_m3 {
            return Vec::new();
        }
        let Ok(commit) = PqkCommitBody::decode(full_payload) else {
            return Vec::new();
        };
        let Some(st) = self.peers.get_mut(&key) else {
            return Vec::new();
        };
        if st.role != PqkRole::Max {
            return Vec::new();
        }
        let dst = SocketAddr::new(st.remote_ip, self.pq_port);

        // Dedup: duplicate M3 replays cached M4 so lost M4 never burns the 65 s retry window!
        if let Some((sid, rseq, ref cached_m4)) = st.last_m4_cache {
            if sid == hdr.session_id && rseq == commit.rot_seq {
                if self.fault.drop_m4 {
                    return Vec::new();
                }
                return vec![PqkOutbound {
                    dst,
                    bytes: cached_m4.clone(),
                }];
            }
        }
        let Some(held) = st.max_held.as_mut() else {
            return Vec::new();
        };
        if held.session_id != hdr.session_id
            || held.rot_seq != commit.rot_seq
            || held.flags != hdr.flags
        {
            return Vec::new();
        }
        let exp_confirm =
            pqk_compute_m3_confirm(&held.k_confirm, hdr.session_id, commit.rot_seq, hdr.flags);
        if !ct_eq_32(&commit.confirm, &exp_confirm) {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        }

        // Non-blocking fault-injection install skew (`VEER_FI_PQK=delay_install_ms=N`):
        // defer kernel PSK installation until `ready_at_ns` without blocking the Tokio loop!
        #[cfg(any(feature = "fault-inject", test))]
        if self.fault.delay_install_ms > 0 {
            let ready_at_ns = match held.delayed_commit {
                Some((_, _, _, ready)) => ready,
                None => {
                    let ready = now_ns
                        .saturating_add(self.fault.delay_install_ms.saturating_mul(1_000_000));
                    held.delayed_commit = Some((hdr, commit.rot_seq, dst, ready));
                    ready
                }
            };
            if now_ns < ready_at_ns {
                return Vec::new();
            }
        }
        let _ = now_ns;

        self.commit_max_held(key, hdr, commit.rot_seq, dst, now_ns, wg_ops)
    }

    fn commit_max_held<C: WgPskOps>(
        &mut self,
        key: (NodeId, u8),
        hdr: PqkHeader,
        rot_seq: u32,
        dst: SocketAddr,
        now_ns: u64,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        let Some(st) = self.peers.get_mut(&key) else {
            return Vec::new();
        };
        // External-writer check on max side before mutating kernel PSK (skipped on first rotation).
        // Gate W2 P1-1: all-zero kernel PSK indicates interface re-creation (not external writer);
        // clear stale in-memory state and proceed to install the new PQ PSK cleanly!
        let settled = settle_unconfirmed(st, wg_ops);
        if settled && st.has_rotated_once {
            if let Some(ref cur) = st.k_cur {
                match wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur) {
                    Ok(false) => match wg_ops.peer_psk_is_zero(&st.iface, &st.wg_pk_remote) {
                        Ok(true) => {
                            st.k_cur = None;
                            st.k_prev = None;
                            st.has_rotated_once = false;
                        }
                        Ok(false) => {
                            let Some(held) = st.max_held.take() else {
                                return Vec::new();
                            };
                            st.mode = PqkPeerMode::ExternalWriterHalted;
                            self.metrics.rot_external_writer =
                                self.metrics.rot_external_writer.saturating_add(1);
                            let m4 =
                                self.build_m4_wire(hdr, rot_seq, PQK_ACK_NACK, &held.k_confirm);
                            if let Some(ref m4_w) = m4 {
                                if let Some(st_mut) = self.peers.get_mut(&key) {
                                    st_mut.last_m4_cache =
                                        Some((held.session_id, held.rot_seq, m4_w.clone()));
                                }
                            }
                            self.refresh_state_gauges();
                            return m4
                                .into_iter()
                                .map(|bytes| PqkOutbound { dst, bytes })
                                .collect();
                        }
                        Err(_) => {
                            let Some(held) = st.max_held.take() else {
                                return Vec::new();
                            };
                            let m4 =
                                self.build_m4_wire(hdr, rot_seq, PQK_ACK_NACK, &held.k_confirm);
                            if let Some(ref m4_w) = m4 {
                                if let Some(st_mut) = self.peers.get_mut(&key) {
                                    st_mut.last_m4_cache =
                                        Some((held.session_id, held.rot_seq, m4_w.clone()));
                                }
                            }
                            return m4
                                .into_iter()
                                .map(|bytes| PqkOutbound { dst, bytes })
                                .collect();
                        }
                    },
                    Err(_) => {
                        let Some(held) = st.max_held.take() else {
                            return Vec::new();
                        };
                        let m4 = self.build_m4_wire(hdr, rot_seq, PQK_ACK_NACK, &held.k_confirm);
                        if let Some(ref m4_w) = m4 {
                            if let Some(st_mut) = self.peers.get_mut(&key) {
                                st_mut.last_m4_cache =
                                    Some((held.session_id, held.rot_seq, m4_w.clone()));
                            }
                        }
                        return m4
                            .into_iter()
                            .map(|bytes| PqkOutbound { dst, bytes })
                            .collect();
                    }
                    Ok(true) => {}
                }
            }
        }

        let Some(held) = st.max_held.take() else {
            return Vec::new();
        };
        // An unsettled peer is NACKed without a write, which keeps the existing marker intact.
        let attempt = settled && !self.fault.force_nack && self.allow_writes;
        let install_ok =
            attempt && write_psk(wg_ops, &st.iface, &st.wg_pk_remote, &held.pending_psk);
        let mut sync_changed = false;
        let status = if install_ok {
            st.k_cur = Some(Box::new(held.pending_psk));
            st.k_prev = None; // Max side keeps no key memory (plan Section 2.2).
            st.s_e_prev = st.s_e_cur.take();
            st.s_e_prev_peer_epoch = st.s_e_cur_peer_epoch;
            st.s_e_cur = if (held.flags & PQK_FLAG_DRAIN) != 0 {
                st.s_e_cur_peer_epoch = 0;
                None
            } else {
                st.s_e_commit_gen = st.s_e_commit_gen.saturating_add(1);
                st.s_e_cur_peer_epoch = held.peer_boot_epoch;
                Some(held.pending_s_e)
            };
            st.has_rotated_once = true;
            st.ladder_rung_level = 0;
            // Gate W2 P1-2: reset stall clock on clean commit so clock steps cannot trigger immediate zero write.
            if now_ns > 0 {
                st.last_hs_advance_mono_ns = now_ns;
            }
            st.last_committed = Some((held.session_id, held.rot_seq));
            st.mode = if (held.flags & PQK_FLAG_DRAIN) != 0 {
                PqkPeerMode::Drained
            } else {
                PqkPeerMode::Pq
            };
            sync_changed = true;
            self.metrics.rot_ok = self.metrics.rot_ok.saturating_add(1);
            PQK_ACK_INSTALLED
        } else {
            if attempt {
                st.unconfirmed = Some(UnconfirmedPsk::Forward(Box::new(held.pending_psk)));
            }
            self.metrics.rot_nack = self.metrics.rot_nack.saturating_add(1);
            PQK_ACK_NACK
        };
        let Some(m4_wire) = self.build_m4_wire(hdr, rot_seq, status, &held.k_confirm) else {
            if sync_changed {
                self.bump_pair_mac_sync();
            }
            self.refresh_state_gauges();
            return Vec::new();
        };
        if let Some(st_mut) = self.peers.get_mut(&key) {
            // Gate W2 P2-3: cache both ok AND nack M4 replies so lost nack replays immediately on M3 retx!
            st_mut.last_m4_cache = Some((held.session_id, held.rot_seq, m4_wire.clone()));
        }
        if sync_changed {
            self.bump_pair_mac_sync();
        }
        self.refresh_state_gauges();
        #[cfg(any(feature = "fault-inject", test))]
        if self.fault.drop_once_m4 {
            self.fault.drop_once_m4 = false;
            return Vec::new();
        }
        if self.fault.drop_m4 {
            return Vec::new();
        }
        vec![PqkOutbound {
            dst,
            bytes: m4_wire,
        }]
    }

    fn build_m4_wire(
        &self,
        m3_hdr: PqkHeader,
        rot_seq: u32,
        status: u8,
        k_confirm: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let confirm =
            pqk_compute_m4_confirm(k_confirm, m3_hdr.session_id, rot_seq, status, m3_hdr.flags);
        let m4_hdr = PqkHeader {
            msg_type: PqkMsgType::Ack,
            frag_idx: 0,
            frag_cnt: 1,
            flags: m3_hdr.flags,
            src: self.my_id,
            dst: m3_hdr.src,
            tx_id: m3_hdr.tx_id,
            session_id: m3_hdr.session_id,
        };
        let m4_body = PqkAckBody {
            rot_seq,
            status,
            confirm,
        }
        .encode();
        encode_pqk_fragments(m4_hdr, &m4_body).ok()?.pop()
    }

    fn handle_m4<C: WgPskOps>(
        &mut self,
        key: (NodeId, u8),
        hdr: PqkHeader,
        full_payload: &[u8],
        now_ns: u64,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        if self.fault.drop_m4 {
            return Vec::new();
        }
        let Ok(ack) = PqkAckBody::decode(full_payload) else {
            return Vec::new();
        };
        let Some(st) = self.peers.get_mut(&key) else {
            return Vec::new();
        };
        let MinPhase::AwaitingM4(ref commit_st) = st.min_phase else {
            return Vec::new();
        };
        if commit_st.session_id != hdr.session_id
            || commit_st.rot_seq != ack.rot_seq
            || commit_st.flags != hdr.flags
        {
            return Vec::new();
        }
        let exp_confirm = pqk_compute_m4_confirm(
            &commit_st.k_confirm,
            hdr.session_id,
            ack.rot_seq,
            ack.status,
            hdr.flags,
        );
        if !ct_eq_32(&ack.confirm, &exp_confirm) {
            self.metrics.rot_bad_auth = self.metrics.rot_bad_auth.saturating_add(1);
            return Vec::new();
        }

        let MinPhase::AwaitingM4(done_commit) =
            std::mem::replace(&mut st.min_phase, MinPhase::Idle)
        else {
            unreachable!();
        };

        if ack.status == PQK_ACK_INSTALLED {
            // Gate W2 P2-2: clear stale K_prev once both sides have confirmed commit.
            st.k_prev = None;
            st.s_e_prev = st.s_e_cur.take();
            st.s_e_prev_peer_epoch = st.s_e_cur_peer_epoch;
            st.s_e_cur = if (done_commit.flags & PQK_FLAG_DRAIN) != 0 {
                st.s_e_cur_peer_epoch = 0;
                None
            } else {
                st.s_e_commit_gen = st.s_e_commit_gen.saturating_add(1);
                st.s_e_cur_peer_epoch = done_commit.peer_boot_epoch;
                Some(done_commit.pending_s_e)
            };
            st.ladder_rung_level = 0;
            // Gate W2 P1-2: reset stall clock on acknowledged commit.
            if now_ns > 0 {
                st.last_hs_advance_mono_ns = now_ns;
            }
            st.last_committed = Some((done_commit.session_id, done_commit.rot_seq));
            st.mode = if (done_commit.flags & PQK_FLAG_DRAIN) != 0 {
                PqkPeerMode::Drained
            } else {
                PqkPeerMode::Pq
            };
            self.metrics.rot_ok = self.metrics.rot_ok.saturating_add(1);
        } else {
            // Gate W2 P2-3: immediate revert ONLY when a known K_prev exists (never overwrite
            // an unknown pre-existing PSK on first-rotation nack) and only advance state on Ok.
            if self.allow_writes {
                if let (Some(prev), Some(cur)) = (&st.k_prev, &st.k_cur) {
                    // Same external-writer check as every other write. A zero PSK is a re-created
                    // interface; a failed read leaves the revert to the `prev` rung.
                    let ours = match wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur) {
                        Ok(true) => Ok(true),
                        Ok(false) => wg_ops.peer_psk_is_zero(&st.iface, &st.wg_pk_remote),
                        Err(e) => Err(e),
                    };
                    match ours {
                        Ok(true) => {
                            if write_psk(wg_ops, &st.iface, &st.wg_pk_remote, prev) {
                                st.k_cur = st.k_prev.take();
                            } else {
                                st.unconfirmed = Some(UnconfirmedPsk::Revert);
                            }
                        }
                        Ok(false) => {
                            st.mode = PqkPeerMode::ExternalWriterHalted;
                            self.metrics.rot_external_writer =
                                self.metrics.rot_external_writer.saturating_add(1);
                        }
                        Err(_) => {}
                    }
                }
            }
            self.metrics.rot_nack = self.metrics.rot_nack.saturating_add(1);
        }
        self.bump_pair_mac_sync();
        self.refresh_state_gauges();
        Vec::new()
    }

    /// Periodic 1 s tick: ingests `dev_cache`, detects exact `last_handshake_unix_s` advances,
    /// drives M1/M3 retransmits and timeouts, and steps the monotonic `tv_sec_frozen_135s`
    /// anti-deadlock ladder.
    pub(crate) fn tick<C: WgPskOps>(
        &mut self,
        now_ns: u64,
        dev_cache: &BTreeMap<String, WgDeviceInfo>,
        my_identity: &NodeIdentity,
        registry: &VerifiedRegistry,
        wg_ops: &mut C,
    ) -> Vec<PqkOutbound> {
        if !self.enabled {
            return Vec::new();
        }
        self.reassembler.expire(now_ns);
        let mut out = Vec::new();
        let keys: Vec<(NodeId, u8)> = self.peers.keys().copied().collect();
        let my_id = self.my_id;
        let jitter_starts = keys.len() >= PQK_JITTER_MIN_PEERS;
        // A deferred peer stays `pending_rotation` and `Idle`; a started one leaves the queue.
        let mut keygen_budget = keygen_cap(
            self.peers
                .values()
                .filter(|p| p.role == PqkRole::Min)
                .count(),
        );

        for key in keys {
            let is_active_in_reg = matches!(registry.lookup(key.0), RegistryLookup::Active(_));
            if !is_active_in_reg {
                self.purge_peer(key.0);
                continue;
            }
            let mut need_start_m1 = false;
            let mut step_ladder_prev = false;
            let mut step_ladder_zero = false;
            let mut ready_delayed_commit: Option<(PqkHeader, u32, SocketAddr)> = None;
            let mut sync_changed = false;
            {
                let st = self.peers.get_mut(&key).unwrap();
                // Before the ifindex comparison, which recognises `k_cur` on a re-created interface.
                let settled = settle_unconfirmed(st, wg_ops);
                // 1. Ingest observed WG device state (if polled this tick).
                if let Some(dev) = dev_cache.get(&st.iface) {
                    // Gate W2 P1-1 & Re-Audit N1: detect interface re-creation (`ifindex` changed)
                    // under running `veerd`. Preserve `s_e_cur`/`s_e_prev` because both daemons still
                    // hold the valid PQ pair-MAC secret across transports 2..4!
                    if dev.ifindex != 0 {
                        // A rotation can finish on the new interface before this 1 s poll sees it. The
                        // kernel then already holds `k_cur`, so there is nothing to reset.
                        let rotated_on_new_iface = st
                            .last_ifindex
                            .is_some_and(|prev| prev != dev.ifindex)
                            && st.k_cur.as_ref().is_some_and(|cur| {
                                !cur.is_zero_ct()
                                    && matches!(
                                        wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur),
                                        Ok(true)
                                    )
                            });
                        if !rotated_on_new_iface
                            && st.last_ifindex.is_some_and(|prev| prev != dev.ifindex)
                        {
                            st.k_cur = None;
                            st.k_prev = None;
                            st.unconfirmed = None;
                            st.has_rotated_once = false;
                            st.last_tx_bytes = 0;
                            st.last_hs_tv_sec = None;
                            st.last_hs_advance_mono_ns = now_ns;
                            st.ladder_rung_level = 0;
                            st.min_phase = MinPhase::Idle;
                            // Keep `max_held`: `min` may already have installed that PSK, and dropping
                            // the session would leave its M3 unanswered until the ladder reaches zero.
                            // The session depends on the WireGuard keys, not on the interface.
                            if dev.public_key.is_some_and(|pk| st.wg_pk_local != Some(pk)) {
                                st.max_held = None;
                            }
                            st.last_m4_cache = None;
                            if st.mode != PqkPeerMode::Drained {
                                st.mode = PqkPeerMode::DegradedZero;
                            }
                            sync_changed = true;
                        }
                        st.last_ifindex = Some(dev.ifindex);
                    }
                    if let Some(local_pk) = dev.public_key {
                        st.wg_pk_local = Some(local_pk);
                    }
                    if let Some(peer_info) = dev.peers.get(&st.wg_pk_remote) {
                        // Gate W2 P1-3: start stall clock at first poll seeing peer even before any handshake.
                        if st.last_hs_advance_mono_ns == 0 {
                            st.last_hs_advance_mono_ns = now_ns;
                        }
                        // Gate W2 P1-2: `!=` handles counter reset to 0 after interface re-creation.
                        if peer_info.tx_bytes != st.last_tx_bytes {
                            st.last_tx_bytes = peer_info.tx_bytes;
                            st.last_tx_grow_mono_ns = now_ns;
                        }
                        // Gate W2 P1-2: `!=` handles backward wall-clock steps (NTP / RTC correction).
                        if let Some(tv_sec) = peer_info.last_handshake_unix_s {
                            if tv_sec > 0 && st.last_hs_tv_sec != Some(tv_sec) {
                                st.last_hs_tv_sec = Some(tv_sec);
                                st.last_hs_advance_mono_ns = now_ns;
                                st.last_forced_rot_ns = now_ns;
                                st.ladder_rung_level = 0;
                                if st.role == PqkRole::Min
                                    && st.mode != PqkPeerMode::ExternalWriterHalted
                                    && st.mode != PqkPeerMode::Drained
                                {
                                    st.pending_rotation = true;
                                }
                            }
                        }

                        // A foreign key over `veerd`'s zero blocks the handshake that would start a
                        // rotation, and an exhausted ladder reads nothing. The flag is current only
                        // because `dev_cache` is polled right before `tick` with no await between;
                        // `settled` rules out an unconfirmed write of our own.
                        if settled
                            && peer_info.preshared_key_set
                            && st.k_cur.as_ref().is_some_and(|k| k.is_zero_ct())
                            && !matches!(
                                st.mode,
                                PqkPeerMode::ExternalWriterHalted | PqkPeerMode::Drained
                            )
                        {
                            st.mode = PqkPeerMode::ExternalWriterHalted;
                            st.min_phase = MinPhase::Idle;
                            // A held M3 must not overwrite the foreign key.
                            st.max_held = None;
                            self.metrics.rot_external_writer =
                                self.metrics.rot_external_writer.saturating_add(1);
                        }
                    }
                }

                // 2. Drive delayed fault-inject commit or expire stale Max held pending entries.
                if let Some(ref held) = st.max_held {
                    if let Some((m3_hdr, rseq, dst, ready_at_ns)) = held.delayed_commit {
                        if now_ns >= ready_at_ns {
                            ready_delayed_commit = Some((m3_hdr, rseq, dst));
                        }
                    } else if now_ns.saturating_sub(held.held_at_ns) > PQK_MAX_HOLD_TIMEOUT_NS {
                        st.max_held = None;
                        self.metrics.rot_timeout = self.metrics.rot_timeout.saturating_add(1);
                    }
                }

                // 3. Handle Min retransmits & commit deadline timeouts.
                let dst = SocketAddr::new(st.remote_ip, self.pq_port);
                match st.min_phase {
                    MinPhase::AwaitingM2(ref mut init_st) => {
                        if now_ns.saturating_sub(init_st.initiated_ns) >= PQK_M1_TIMEOUT_NS {
                            st.min_phase = MinPhase::Idle;
                            self.metrics.rot_timeout = self.metrics.rot_timeout.saturating_add(1);
                        } else if now_ns.saturating_sub(init_st.last_tx_ns) >= PQK_M1_RETX_NS {
                            init_st.last_tx_ns = now_ns;
                            if !self.fault.drop_m1 {
                                for f in &init_st.m1_frags {
                                    out.push(PqkOutbound {
                                        dst,
                                        bytes: f.clone(),
                                    });
                                }
                            }
                        }
                    }
                    MinPhase::AwaitingM4(ref mut commit_st) => {
                        if now_ns >= commit_st.commit_deadline_ns {
                            st.min_phase = MinPhase::Idle;
                            sync_changed = true;
                            self.metrics.rot_timeout = self.metrics.rot_timeout.saturating_add(1);
                        } else if now_ns >= commit_st.m3_not_before_ns
                            && (commit_st.last_tx_ns == 0
                                || now_ns.saturating_sub(commit_st.last_tx_ns) >= PQK_M3_RETX_NS)
                        {
                            commit_st.last_tx_ns = now_ns;
                            if !self.fault.drop_m3 {
                                out.push(PqkOutbound {
                                    dst,
                                    bytes: commit_st.m3_wire.clone(),
                                });
                            }
                        }
                    }
                    MinPhase::Idle => {
                        #[cfg(any(feature = "fault-inject", test))]
                        if st.role == PqkRole::Min
                            && self.fault.rotate_interval_s > 0
                            && st.last_hs_advance_mono_ns > 0
                            && st.ladder_rung_level == 0
                            && st.mode == PqkPeerMode::Pq
                        {
                            let iv_ns = self.fault.rotate_interval_s.saturating_mul(1_000_000_000);
                            if now_ns.saturating_sub(st.last_forced_rot_ns) >= iv_ns {
                                st.last_forced_rot_ns = now_ns;
                                st.pending_rotation = true;
                            }
                        }
                        if st.role == PqkRole::Min
                            && st.pending_rotation
                            && st.wg_pk_local.is_some()
                            && st.mode != PqkPeerMode::ExternalWriterHalted
                            && st.mode != PqkPeerMode::Drained
                        {
                            let due = *st.rot_not_before_ns.get_or_insert_with(|| {
                                let jitter = if jitter_starts {
                                    start_jitter_ns(my_id, st.peer_id, st.tx_id)
                                } else {
                                    0
                                };
                                now_ns.saturating_add(jitter)
                            });
                            need_start_m1 = now_ns >= due;
                        }
                    }
                }

                // 4. Anti-deadlock ladder (monotonic `tv_sec_frozen_135s` locked by PQ0-3).
                #[cfg(any(feature = "fault-inject", test))]
                let (min_prev_ns, min_zero_ns, max_zero_ns) = (
                    self.fault
                        .ladder_prev_s
                        .map(|s| s.saturating_mul(1_000_000_000))
                        .unwrap_or(PQK_LADDER_MIN_PREV_NS),
                    self.fault
                        .ladder_zero_s
                        .map(|s| s.saturating_mul(1_000_000_000))
                        .unwrap_or(PQK_LADDER_MIN_ZERO_NS),
                    self.fault
                        .ladder_max_zero_s
                        .map(|s| s.saturating_mul(1_000_000_000))
                        .unwrap_or(PQK_LADDER_MAX_ZERO_NS),
                );
                #[cfg(not(any(feature = "fault-inject", test)))]
                let (min_prev_ns, min_zero_ns, max_zero_ns) = (
                    PQK_LADDER_MIN_PREV_NS,
                    PQK_LADDER_MIN_ZERO_NS,
                    PQK_LADDER_MAX_ZERO_NS,
                );
                let tx_recent = st.last_tx_grow_mono_ns > 0
                    && now_ns.saturating_sub(st.last_tx_grow_mono_ns) <= PQK_STALL_TX_RECENT_NS;
                let hs_tracked = st.last_hs_advance_mono_ns > 0;
                // Gate W2 P1-3: also arm ladder when no handshake has ever completed since startup
                // (e.g. rebooted host with a static PSK vs surviving peer on zero).
                let stall_eligible = tx_recent || st.last_hs_tv_sec.is_none();
                if settled
                    && stall_eligible
                    && hs_tracked
                    && st.mode != PqkPeerMode::ExternalWriterHalted
                    && st.mode != PqkPeerMode::Drained
                {
                    let stalled_ns = now_ns.saturating_sub(st.last_hs_advance_mono_ns);
                    match st.role {
                        PqkRole::Min => {
                            if stalled_ns >= min_zero_ns && st.ladder_rung_level < 2 {
                                step_ladder_zero = true;
                            } else if stalled_ns >= min_prev_ns && st.ladder_rung_level < 1 {
                                if st.k_prev.is_some() {
                                    step_ladder_prev = true;
                                } else {
                                    // Gate W2 P2-1: skip absent `prev` rung at 135 s; wait until 150 s for `zero`.
                                    st.ladder_rung_level = 1;
                                }
                            }
                        }
                        PqkRole::Max => {
                            if stalled_ns >= max_zero_ns && st.ladder_rung_level < 2 {
                                step_ladder_zero = true;
                            }
                        }
                    }
                }
            }

            if sync_changed {
                self.bump_pair_mac_sync();
            }

            if let Some((m3_hdr, rseq, dst)) = ready_delayed_commit {
                out.extend(self.commit_max_held(key, m3_hdr, rseq, dst, now_ns, wg_ops));
            } else if step_ladder_prev && self.allow_writes {
                // Gate W2 P2-5 & P2-6: check external writer before stepping ladder, distinguish
                // transient Netlink error from confirmed external writer, and keep `k_prev` on error.
                let mut skip_step = false;
                {
                    let st = self.peers.get_mut(&key).unwrap();
                    if st.has_rotated_once {
                        if let Some(ref cur) = st.k_cur {
                            match wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur) {
                                Ok(false) => {
                                    match wg_ops.peer_psk_is_zero(&st.iface, &st.wg_pk_remote) {
                                        Ok(false) => {
                                            st.mode = PqkPeerMode::ExternalWriterHalted;
                                            st.min_phase = MinPhase::Idle;
                                            self.metrics.rot_external_writer =
                                                self.metrics.rot_external_writer.saturating_add(1);
                                            skip_step = true;
                                        }
                                        Err(_) => {
                                            skip_step = true;
                                        }
                                        Ok(true) => {}
                                    }
                                }
                                Err(_) => {
                                    skip_step = true;
                                }
                                Ok(true) => {}
                            }
                        }
                    }
                    if !skip_step {
                        if let Some(ref prev) = st.k_prev {
                            if write_psk(wg_ops, &st.iface, &st.wg_pk_remote, prev) {
                                st.k_cur = st.k_prev.take();
                                st.ladder_rung_level = 1;
                                self.metrics.ladder_prev =
                                    self.metrics.ladder_prev.saturating_add(1);
                            } else {
                                st.unconfirmed = Some(UnconfirmedPsk::Revert);
                            }
                            // A late M4 must not clear the `k_prev` this revert depends on.
                            st.min_phase = MinPhase::Idle;
                        }
                    }
                }
                if !skip_step {
                    self.bump_pair_mac_sync();
                }
            } else if step_ladder_zero && self.allow_writes {
                let mut skip_step = false;
                let mut stepped = false;
                {
                    let st = self.peers.get_mut(&key).unwrap();
                    if st.has_rotated_once {
                        if let Some(ref cur) = st.k_cur {
                            match wg_ops.verify_peer_psk(&st.iface, &st.wg_pk_remote, cur) {
                                Ok(false) => {
                                    match wg_ops.peer_psk_is_zero(&st.iface, &st.wg_pk_remote) {
                                        Ok(false) => {
                                            st.mode = PqkPeerMode::ExternalWriterHalted;
                                            st.min_phase = MinPhase::Idle;
                                            st.max_held = None;
                                            self.metrics.rot_external_writer =
                                                self.metrics.rot_external_writer.saturating_add(1);
                                            skip_step = true;
                                        }
                                        Err(_) => {
                                            skip_step = true;
                                        }
                                        Ok(true) => {}
                                    }
                                }
                                Err(_) => {
                                    skip_step = true;
                                }
                                Ok(true) => {}
                            }
                        }
                    }
                    if !skip_step {
                        let zero = PskSecret::zero();
                        // No marker on failure: the all-zero branches above accept a zero PSK.
                        if write_psk(wg_ops, &st.iface, &st.wg_pk_remote, &zero) {
                            // Gate W2 Re-Audit P1-5/N1: keep `s_e_cur`/`s_e_prev` intact when WG PSK
                            // steps to zero so pair-MAC stays PQ across all transports; peer reboot
                            // is already handled by authenticated `boot_epoch` advance + unlatched RX.
                            st.k_prev = None;
                            st.k_cur = Some(Box::new(zero));
                            st.ladder_rung_level = 2;
                            st.mode = PqkPeerMode::DegradedZero;
                            st.min_phase = MinPhase::Idle;
                            st.max_held = None;
                            self.metrics.ladder_zero = self.metrics.ladder_zero.saturating_add(1);
                            stepped = true;
                        }
                    }
                }
                if stepped {
                    self.bump_pair_mac_sync();
                }
            } else if need_start_m1 && keygen_budget > 0 {
                // Counts attempts, so a failing CSPRNG cannot exceed the cap either.
                keygen_budget -= 1;
                if let Some(frags) = self.start_m1(key, now_ns, my_identity) {
                    out.extend(frags);
                }
            }
        }

        self.refresh_state_gauges();
        out
    }

    fn start_m1(
        &mut self,
        key: (NodeId, u8),
        now_ns: u64,
        my_identity: &NodeIdentity,
    ) -> Option<Vec<PqkOutbound>> {
        let session_id = self.next_session_id().ok()?;
        let mut mlkem_seed_raw = Zeroizing::new([0u8; 64]);
        let mut x_sk = Zeroizing::new([0u8; 32]);
        self.fill_random(&mut *mlkem_seed_raw).ok()?;
        self.fill_random(&mut *x_sk).ok()?;

        let t0 = Instant::now();
        let mut seed_arr = MlKemSeed::from(*mlkem_seed_raw);
        let dk = Box::new(DecapsulationKey::<MlKem768>::from_seed(seed_arr));
        seed_arr.as_mut_slice().zeroize();
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let x_pk_min = x25519_public_from_secret(&x_sk).ok()?;
        let kem_us = t0.elapsed().as_micros() as u64;
        self.metrics.kem_us_total = self.metrics.kem_us_total.saturating_add(kem_us);

        let st = self.peers.get_mut(&key)?;
        let local_pk = st.wg_pk_local?;
        st.rot_seq = st.rot_seq.wrapping_add(1).max(1);
        st.pending_rotation = false;
        let rot_seq = st.rot_seq;
        let flags = if self.drain { PQK_FLAG_DRAIN } else { 0 };
        let mut ek_box = Box::new([0u8; MLKEM768_EK_LEN]);
        ek_box.copy_from_slice(ek_bytes.as_ref());
        let init = PqkInitBody {
            rot_seq,
            boot_epoch: self.boot_epoch,
            x25519_e: x_pk_min,
            mlkem768_ek: ek_box,
        };
        let m1_body = init.encode();
        let hdr = PqkHeader {
            msg_type: PqkMsgType::Init,
            frag_idx: 0,
            frag_cnt: 2,
            flags,
            src: self.my_id,
            dst: st.peer_id,
            tx_id: st.tx_id,
            session_id,
        };
        let sign_in = pqk_signing_input(&hdr, &m1_body, &local_pk, &st.wg_pk_remote);
        let sig = my_identity.sign(&sign_in);
        let mut full = Vec::with_capacity(PQK_M1_BODY_LEN + PQK_SIG_LEN);
        full.extend_from_slice(&m1_body);
        full.extend_from_slice(&sig);
        let m1_frags = encode_pqk_fragments(hdr, &full).ok()?;
        let dst = SocketAddr::new(st.remote_ip, self.pq_port);
        st.min_phase = MinPhase::AwaitingM2(Box::new(MinInFlightInit {
            session_id,
            rot_seq,
            flags,
            initiated_ns: now_ns,
            last_tx_ns: now_ns,
            x25519_sk: x_sk,
            mlkem_dk: dk,
            m1_body,
            m1_frags: m1_frags.clone(),
        }));
        if self.fault.drop_m1 {
            return Some(Vec::new());
        }
        Some(
            m1_frags
                .into_iter()
                .map(|bytes| PqkOutbound { dst, bytes })
                .collect(),
        )
    }
}

#[cfg(test)]
#[path = "pqk_model.rs"]
mod model;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use veer_common::{encode_hex, IdentityMode, MeshRegistry, RegistryNodeRecord};

    #[derive(Clone, Default)]
    pub(super) struct MockWgOps {
        pub(super) ifindex: u32,
        pub(super) local_pk: [u8; 32],
        pub(super) peer_pk: [u8; 32],
        pub(super) psk: [u8; 32],
        pub(super) hs_tv_sec: Option<i64>,
        pub(super) tx_bytes: u64,
        pub(super) set_calls: u64,
        pub(super) fail_set: bool,
        /// The `set_peer_psk` call with this ordinal stores the PSK and still returns `Err`.
        pub(super) applied_err_at_set: Option<u64>,
        /// Number of `verify_peer_psk` calls that fail after that injected write.
        pub(super) verify_err_after: u32,
        pub(super) verify_err_left: u32,
    }

    impl WgPskOps for MockWgOps {
        fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
            let mut dev = WgDeviceInfo {
                ifindex: if self.ifindex == 0 { 10 } else { self.ifindex },
                ifname: ifname.to_string(),
                public_key: Some(self.local_pk),
                listen_port: 51900,
                peers: BTreeMap::new(),
            };
            dev.peers.insert(
                self.peer_pk,
                veer_dataplane::WgPeerInfo {
                    public_key: self.peer_pk,
                    endpoint: None,
                    last_handshake_age_s: self.hs_tv_sec.map(|_| 1),
                    last_handshake_unix_s: self.hs_tv_sec,
                    rx_bytes: self.tx_bytes,
                    tx_bytes: self.tx_bytes,
                    persistent_keepalive_s: 0,
                    allowed_ips: Vec::new(),
                    preshared_key_set: self.psk != [0u8; 32],
                },
            );
            Ok(dev)
        }

        fn set_peer_psk(
            &mut self,
            _ifname: &str,
            pubkey: &[u8; 32],
            psk: &PskSecret,
        ) -> Result<(), String> {
            self.set_calls += 1;
            if self.fail_set || pubkey != &self.peer_pk {
                return Err("injected set_peer_psk failure".to_string());
            }
            self.psk = *psk.as_bytes();
            if self.applied_err_at_set == Some(self.set_calls) {
                self.verify_err_left = self.verify_err_after;
                return Err("injected post-ACK read-back failure".to_string());
            }
            Ok(())
        }

        fn verify_peer_psk(
            &mut self,
            _ifname: &str,
            pubkey: &[u8; 32],
            expected: &PskSecret,
        ) -> Result<bool, String> {
            if pubkey != &self.peer_pk {
                return Err("unknown peer".to_string());
            }
            if self.verify_err_left > 0 {
                self.verify_err_left -= 1;
                return Err("injected GET_DEVICE failure".to_string());
            }
            Ok(expected.ct_eq(&self.psk))
        }

        fn peer_psk_is_zero(&mut self, _ifname: &str, pubkey: &[u8; 32]) -> Result<bool, String> {
            if pubkey != &self.peer_pk {
                return Err("unknown peer".to_string());
            }
            Ok(PskSecret::zero().ct_eq(&self.psk))
        }
    }

    pub(super) struct SimPair {
        pub(super) rt1: PqkRuntime,
        pub(super) rt2: PqkRuntime,
        pub(super) id1: NodeIdentity,
        pub(super) id2: NodeIdentity,
        pub(super) vr1: VerifiedRegistry,
        pub(super) vr2: VerifiedRegistry,
        pub(super) wg1: MockWgOps,
        pub(super) wg2: MockWgOps,
        pub(super) ip1: IpAddr,
        pub(super) ip2: IpAddr,
    }

    /// Config of node 1 or 2 of the two-node sim; the model also uses it to restart `veerd`.
    pub(super) fn sim_cfg(my: u16, drain: bool) -> AgentConfig {
        let admin = NodeIdentity::from_seed([0xAA; 32]).unwrap();
        let (peer, loc, rem, peer_pk) = if my == 1 {
            (2, "10.98.0.1", "10.98.0.2", [0x62; 32])
        } else {
            (1, "10.98.0.2", "10.98.0.1", [0x61; 32])
        };
        let peer_pk_hex = encode_hex(&peer_pk);
        let toml = format!(
            r#"
wg_write_enabled = true
wg_pq_psk_enabled = true
wg_pq_port = 52040
wg_pq_drain = {drain}
[identity]
mode = "enforce"
mesh_admin_pk = "{}"
node_key_path = "/tmp/k"
registry_path = "/tmp/r"
[probe]
node_id = {my}
node_name = "n{my}"
netns = "srv6-lab-pq"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = {peer}
peer_name = "n{peer}"
iface = "wg-p"
local_addr = "{loc}"
remote_addr = "{rem}"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "{peer_pk_hex}"
"#,
            encode_hex(&admin.ed25519_pk())
        );
        let cfg = AgentConfig::from_toml_str(&toml).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.identity.mode, IdentityMode::Enforce);
        cfg
    }

    pub(super) fn mk_sim_pair(drain: bool) -> SimPair {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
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
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), n1, &id1).unwrap();
        let vr2 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), n2, &id2).unwrap();

        let wg_pk1 = [0x61; 32];
        let wg_pk2 = [0x62; 32];
        let cfg1 = sim_cfg(1, drain);
        let cfg2 = sim_cfg(2, drain);
        let mut rt1 = PqkRuntime::new(&cfg1, 100, true);
        let mut rt2 = PqkRuntime::new(&cfg2, 200, true);
        rt1.test_rng_seed = Some(0x1111_2222_3333_4444);
        rt2.test_rng_seed = Some(0x5555_6666_7777_8888);

        SimPair {
            rt1,
            rt2,
            id1,
            id2,
            vr1,
            vr2,
            wg1: MockWgOps {
                local_pk: wg_pk1,
                peer_pk: wg_pk2,
                hs_tv_sec: Some(1_700_000_000),
                tx_bytes: 1000,
                ..Default::default()
            },
            wg2: MockWgOps {
                local_pk: wg_pk2,
                peer_pk: wg_pk1,
                hs_tv_sec: Some(1_700_000_000),
                tx_bytes: 1000,
                ..Default::default()
            },
            ip1: IpAddr::V4(Ipv4Addr::new(10, 98, 0, 1)),
            ip2: IpAddr::V4(Ipv4Addr::new(10, 98, 0, 2)),
        }
    }

    impl SimPair {
        fn step_tick(&mut self, now_ns: u64) -> (Vec<PqkOutbound>, Vec<PqkOutbound>) {
            let mut c1 = BTreeMap::new();
            self.rt1.poll_wg_devices(&mut self.wg1, &mut c1);
            let out1 = self
                .rt1
                .tick(now_ns, &c1, &self.id1, &self.vr1, &mut self.wg1);
            let mut c2 = BTreeMap::new();
            self.rt2.poll_wg_devices(&mut self.wg2, &mut c2);
            let out2 = self
                .rt2
                .tick(now_ns, &c2, &self.id2, &self.vr2, &mut self.wg2);
            (out1, out2)
        }

        fn deliver(&mut self, from_1: Vec<PqkOutbound>, from_2: Vec<PqkOutbound>, now_ns: u64) {
            let mut q1 = from_1;
            let mut q2 = from_2;
            for _ in 0..8 {
                if q1.is_empty() && q2.is_empty() {
                    break;
                }
                let mut next2 = Vec::new();
                for pkt in q1.drain(..) {
                    next2.extend(self.rt2.handle_rx(
                        SocketAddr::new(self.ip1, 52040),
                        &pkt.bytes,
                        now_ns,
                        &self.id2,
                        &self.vr2,
                        &mut self.wg2,
                    ));
                }
                let mut next1 = Vec::new();
                for pkt in q2.drain(..) {
                    next1.extend(self.rt1.handle_rx(
                        SocketAddr::new(self.ip2, 52040),
                        &pkt.bytes,
                        now_ns,
                        &self.id1,
                        &self.vr1,
                        &mut self.wg1,
                    ));
                }
                q1 = next1;
                q2 = next2;
            }
        }
    }

    /// `max` re-creates its WireGuard interface and `min` starts a rotation over the new one before the
    /// next 1 s poll of `max` notices. Whatever part of the exchange lands before that poll, both sides
    /// must end on the same non-zero PSK without waiting for the next handshake (up to 120 s).
    #[test]
    fn rotation_racing_interface_recreation_commits() {
        let s = 1_000_000_000u64;
        // Messages that reach their peer before `max` polls: M1; M1..M2; M1..M4.
        for before_poll in 1..=3 {
            let mut sim = mk_sim_pair(false);
            let (o1, o2) = sim.step_tick(10 * s);
            sim.deliver(o1, o2, 10 * s);
            assert_eq!(sim.rt2.metrics().rot_ok, 1);

            sim.wg2.ifindex = 77;
            sim.wg2.psk = [0u8; 32];
            sim.wg2.tx_bytes = 0;
            sim.wg2.hs_tv_sec = Some(1_700_000_050);
            sim.wg1.hs_tv_sec = Some(1_700_000_050);

            let mut c1 = BTreeMap::new();
            sim.rt1.poll_wg_devices(&mut sim.wg1, &mut c1);
            let m1 = sim.rt1.tick(20 * s, &c1, &sim.id1, &sim.vr1, &mut sim.wg1);
            assert!(!m1.is_empty(), "the new handshake must start a rotation");
            let (a1, a2) = (
                SocketAddr::new(sim.ip1, 52040),
                SocketAddr::new(sim.ip2, 52040),
            );
            let to_max =
                |sim: &mut SimPair, pkts: Vec<PqkOutbound>, now: u64| -> Vec<PqkOutbound> {
                    let mut out = Vec::new();
                    for p in pkts {
                        out.extend(sim.rt2.handle_rx(
                            a1,
                            &p.bytes,
                            now,
                            &sim.id2,
                            &sim.vr2,
                            &mut sim.wg2,
                        ));
                    }
                    out
                };
            let to_min =
                |sim: &mut SimPair, pkts: Vec<PqkOutbound>, now: u64| -> Vec<PqkOutbound> {
                    let mut out = Vec::new();
                    for p in pkts {
                        out.extend(sim.rt1.handle_rx(
                            a2,
                            &p.bytes,
                            now,
                            &sim.id1,
                            &sim.vr1,
                            &mut sim.wg1,
                        ));
                    }
                    out
                };
            let poll_max = |sim: &mut SimPair| {
                let mut c2 = BTreeMap::new();
                sim.rt2.poll_wg_devices(&mut sim.wg2, &mut c2);
                let out = sim
                    .rt2
                    .tick(20 * s + s / 2, &c2, &sim.id2, &sim.vr2, &mut sim.wg2);
                assert!(out.is_empty());
            };

            let m2 = to_max(&mut sim, m1, 20 * s);
            if before_poll == 1 {
                poll_max(&mut sim);
            }
            let m3 = to_min(&mut sim, m2, 20 * s);
            if before_poll == 2 {
                poll_max(&mut sim);
            }
            let m4 = to_max(&mut sim, m3, 20 * s);
            if before_poll == 3 {
                poll_max(&mut sim);
            }
            to_min(&mut sim, m4, 20 * s);

            assert_ne!(
                sim.wg2.psk, [0u8; 32],
                "case {before_poll}: max never installed the PSK"
            );
            assert_eq!(sim.wg1.psk, sim.wg2.psk, "case {before_poll}");
            for m in [sim.rt1.metrics(), sim.rt2.metrics()] {
                assert_eq!(m.rot_ok, 2, "case {before_poll}");
                assert_eq!(m.peers_pq, 1, "case {before_poll}");
                assert_eq!(m.rot_external_writer, 0, "case {before_poll}");
            }
        }
    }

    /// Wave 2 PR 5: FIPS 203 ML-KEM-768 deterministic keygen/encap/decap KAT & invalid-EK rejection.
    #[test]
    fn ml_kem_768_fips203_kat() {
        let seed = MlKemSeed::from([0x42u8; 64]);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        assert_eq!(ek_bytes.len(), MLKEM768_EK_LEN);

        let ek = EncapsulationKey::<MlKem768>::new(&ek_bytes).unwrap();
        let m = B32::from([0x24u8; 32]);
        let (ct, ss_enc) = ek.encapsulate_deterministic(&m);
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(ss_enc, ss_dec);

        // Implicit rejection: corrupting 1 bit of ciphertext yields a pseudorandom (different) SS.
        let mut ct_bad = ct;
        ct_bad[0] ^= 0x01;
        let ss_bad = dk.decapsulate(&ct_bad);
        assert_ne!(ss_bad, ss_enc);

        // Pin deterministic FIPS 203 ML-KEM-768 outputs (Gate W2 P2-20).
        let ek_h = encode_hex(blake3::hash(ek_bytes.as_ref()).as_bytes());
        let ct_h = encode_hex(blake3::hash(ct.as_ref()).as_bytes());
        let ss_h = encode_hex(ss_enc.as_ref());
        let ss_bad_h = encode_hex(ss_bad.as_ref());
        assert_eq!(
            (
                ek_h.as_str(),
                ct_h.as_str(),
                ss_h.as_str(),
                ss_bad_h.as_str()
            ),
            (
                "fa88246c20b3b266f6dd762098c644f8758af78f1214964c87e50ac969082eb3",
                "6b9d7dd4f32be638ad2a2827bcd3c25dc1775227ce7cfffa6966f9aca01e366b",
                "bcf2af3bd39ae7ab59ce584a3731e1b93fdefba36d30a828275d1aabf5d27d1e",
                "ea3a897180b23f168bc0bcd58fc3b0597b986c77638e65217270c257a3d9099f",
            )
        );

        // FIPS 203 modulus validation: all-0xFF encapsulation key has coefficients >= q = 3329 -> rejected!
        let bad_ek = Array::from([0xffu8; MLKEM768_EK_LEN]);
        assert!(EncapsulationKey::<MlKem768>::new(&bad_ek).is_err());
    }

    /// Wave 2 PR 5: Unknown and revoked senders are dropped BEFORE Ed25519 or ML-KEM crypto.
    #[test]
    fn pqk1_rejects_unknown_revoked_before_crypto() {
        let mut sim = mk_sim_pair(false);
        let (o1, o2) = sim.step_tick(1_000_000_000);
        sim.deliver(o1, o2, 1_000_000_000);

        // Revoke node 1 in node 2's registry.
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let mut reg = MeshRegistry {
            generation: 2,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&sim.id1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: true,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&sim.id2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr2_rev =
            VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(2).unwrap(), &sim.id2)
                .unwrap();

        // Trigger a fresh M1 from node 1 and feed to node 2 with revoked registry.
        sim.wg1.hs_tv_sec = Some(1_700_000_120);
        let (m1s, _) = sim.step_tick(120_000_000_000);
        assert_eq!(m1s.len(), 2);
        let kem_before = sim.rt2.metrics().kem_us_total;
        let bad_before = sim.rt2.metrics().rot_bad_auth;
        for pkt in &m1s {
            let reply = sim.rt2.handle_rx(
                SocketAddr::new(sim.ip1, 52040),
                &pkt.bytes,
                120_000_000_000,
                &sim.id2,
                &vr2_rev,
                &mut sim.wg2,
            );
            assert!(reply.is_empty());
        }
        assert_eq!(
            sim.rt2.metrics().kem_us_total,
            kem_before,
            "revoked peer must not invoke KEM"
        );
        assert_eq!(
            sim.rt2.metrics().rot_bad_auth,
            bad_before,
            "revoked peer must drop before Ed25519"
        );
    }

    /// Wave 2 PR 5: Deterministic simulation of EVERY row in the Plan Section 2.2 fault table:
    /// steady rotation, M1/M2 loss, M3 loss (min rung 135s), M4 loss + duplicate M3 cached M4 replay,
    /// max nack (immediate K_prev revert), host reboot max (min zero 150s), host reboot min (max zero 165s),
    /// external writer halt, and wg_pq_drain clean all-zero commit.
    #[test]
    fn pqk1_ladder_resolves_fault_table() {
        let s = 1_000_000_000u64;

        // 1) Steady rotation: both sides converge on identical non-zero PSK.
        let mut sim = mk_sim_pair(false);
        let (o1, o2) = sim.step_tick(10 * s);
        sim.deliver(o1, o2, 10 * s);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_eq!(sim.rt1.metrics().rot_ok, 1);
        assert_eq!(sim.rt2.metrics().rot_ok, 1);
        let k1 = sim.wg1.psk;

        // 2) M1/M2 lost -> retries succeed or skip cleanly with 0 mismatch.
        sim.wg1.hs_tv_sec = Some(1_700_000_120);
        sim.wg2.hs_tv_sec = Some(1_700_000_120);
        let (o1, o2) = sim.step_tick(130 * s);
        assert_eq!(o1.len(), 2);
        let _ = o2;
        // Drop first M1, let retransmit at +2 s succeed!
        let (o1_retx, o2_retx) = sim.step_tick(132 * s);
        assert_eq!(o1_retx.len(), 2);
        sim.deliver(o1_retx, o2_retx, 132 * s);
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_ne!(sim.wg1.psk, k1);
        let k2 = sim.wg1.psk;

        // 3) Max NACK -> immediate revert on min to K_prev (k2)!
        sim.wg2.fail_set = true;
        sim.wg1.hs_tv_sec = Some(1_700_000_240);
        sim.wg2.hs_tv_sec = Some(1_700_000_240);
        let (o1, o2) = sim.step_tick(250 * s);
        sim.deliver(o1, o2, 250 * s);
        assert_eq!(
            sim.wg1.psk, k2,
            "min must revert immediately to K_prev on max nack"
        );
        assert_eq!(sim.wg2.psk, k2);
        assert_eq!(sim.rt1.metrics().rot_nack, 1);
        sim.wg2.fail_set = false;

        // 4) M4 lost -> min retransmits M3, max replays CACHED M4 cleanly!
        sim.wg1.hs_tv_sec = Some(1_700_000_360);
        sim.wg2.hs_tv_sec = Some(1_700_000_360);
        let (o1, o2) = sim.step_tick(370 * s);
        // Deliver M1 -> M2 -> M3, drop M4!
        sim.rt2.fault.drop_m4 = true;
        sim.deliver(o1, o2, 370 * s);
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_eq!(sim.rt2.metrics().rot_ok, 3);
        assert_eq!(sim.rt1.metrics().rot_ok, 2); // min still awaiting M4
                                                 // Re-enable M4; min retransmits M3 at +1s -> max replays cached M4!
        sim.rt2.fault.drop_m4 = false;
        let (m3_retx, _) = sim.step_tick(371 * s);
        assert_eq!(m3_retx.len(), 1);
        sim.deliver(m3_retx, Vec::new(), 371 * s);
        assert_eq!(
            sim.rt1.metrics().rot_ok,
            3,
            "duplicate M3 must replay cached M4"
        );
        let k3 = sim.wg1.psk;

        // 5) M3 lost (all retries) -> min installs K_next while max stays on K_prev (k3);
        //    at 135 s of monotonic stall while tx_bytes grows, min steps rung="prev" back to k3!
        sim.rt1.fault.drop_m3 = true;
        sim.wg1.hs_tv_sec = Some(1_700_000_480);
        sim.wg2.hs_tv_sec = Some(1_700_000_480);
        let (o1, o2) = sim.step_tick(490 * s);
        sim.deliver(o1, o2, 490 * s);
        assert_ne!(sim.wg1.psk, k3);
        assert_eq!(sim.wg2.psk, k3);
        sim.rt1.fault.drop_m3 = false;
        // Advance past commit deadline (65s) -> timeout, then advance to 490 + 135 = 625 s with tx growth.
        sim.wg1.tx_bytes += 500;
        let _ = sim.step_tick(560 * s);
        sim.wg1.tx_bytes += 500;
        let _ = sim.step_tick(625 * s);
        assert_eq!(sim.wg1.psk, k3, "min ladder 135s rung must restore K_prev");
        assert_eq!(sim.rt1.metrics().ladder_prev, 1);

        // 6) Host reboot max (max kernel PSK becomes all-zero) -> min reaches zero rung at 150 s!
        sim.wg2.psk = [0u8; 32];
        sim.wg1.tx_bytes += 500;
        let _ = sim.step_tick(640 * s); // 490 + 150 = 640 s
        assert_eq!(
            sim.wg1.psk, [0u8; 32],
            "min ladder 150s rung must reach all-zero"
        );
        assert_eq!(sim.rt1.metrics().peers_degraded_zero, 1);
        assert_eq!(sim.rt1.metrics().ladder_zero, 1);

        // 7) Host reboot min -> max reaches zero rung at 165 s!
        sim.wg2.psk = k3;
        sim.wg2.tx_bytes += 500;
        let _ = sim.step_tick(655 * s); // 490 + 165 = 655 s
        assert_eq!(
            sim.wg2.psk, [0u8; 32],
            "max ladder 165s rung must reach all-zero"
        );
        assert_eq!(sim.rt2.metrics().peers_degraded_zero, 1);

        // Recovery back to PQ on next handshake advance!
        sim.wg1.hs_tv_sec = Some(1_700_000_700);
        sim.wg2.hs_tv_sec = Some(1_700_000_700);
        let (o1, o2) = sim.step_tick(700 * s);
        sim.deliver(o1, o2, 700 * s);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_eq!(sim.rt1.metrics().peers_degraded_zero, 0);
        assert_eq!(sim.rt2.metrics().peers_degraded_zero, 0);

        // 8) External writer (e.g. Rosenpass) modifies kernel PSK -> peer halts rotation!
        sim.wg1.psk = [0xee; 32];
        sim.wg1.hs_tv_sec = Some(1_700_000_820);
        sim.wg2.hs_tv_sec = Some(1_700_000_820);
        let (o1, o2) = sim.step_tick(820 * s);
        sim.deliver(o1, o2, 820 * s);
        assert_eq!(sim.rt1.metrics().rot_external_writer, 1);
        assert_eq!(
            sim.wg1.psk, [0xee; 32],
            "external writer PSK must never be overwritten"
        );

        // 9) Clean decommission drain (`wg_pq_drain = true`) commits all-zero on both sides and halts!
        let mut drain_sim = mk_sim_pair(true);
        drain_sim.wg1.psk = [0xab; 32];
        drain_sim.wg2.psk = [0xab; 32];
        let (o1, o2) = drain_sim.step_tick(10 * s);
        drain_sim.deliver(o1, o2, 10 * s);
        assert_eq!(drain_sim.wg1.psk, [0u8; 32]);
        assert_eq!(drain_sim.wg2.psk, [0u8; 32]);
        assert_eq!(drain_sim.rt1.metrics().rot_ok, 1);
        assert_eq!(drain_sim.rt2.metrics().rot_ok, 1);

        // 10) Non-blocking fault-inject `delay_install_ms` parser + 3 s skew simulation.
        let parsed = PqkFaultConfig::parse("drop=M3|M4,delay_install_ms=3000,nack");
        assert!(parsed.drop_m3 && parsed.drop_m4 && parsed.force_nack && !parsed.drop_m1);
        assert_eq!(parsed.delay_install_ms, 3000);
        let mut skew_sim = mk_sim_pair(false);
        // Gate W2 P1-7: peers start in Pending mode (peers_pq == 0 before first commit).
        assert_eq!(skew_sim.rt1.metrics().peers_pq, 0);
        assert_eq!(skew_sim.rt2.metrics().peers_pq, 0);
        skew_sim.rt2.fault.delay_install_ms = 3000;
        let (o1, o2) = skew_sim.step_tick(10 * s);
        skew_sim.deliver(o1, o2, 10 * s);
        assert_ne!(
            skew_sim.wg1.psk, [0u8; 32],
            "min installed PSK_next immediately"
        );
        assert_eq!(
            skew_sim.wg2.psk, [0u8; 32],
            "max defers install during 3 s skew window"
        );
        let (o1, o2) = skew_sim.step_tick(14 * s);
        skew_sim.deliver(o1, o2, 14 * s);
        assert_eq!(
            skew_sim.wg1.psk, skew_sim.wg2.psk,
            "max installs PSK_next after skew expires"
        );
        assert_eq!(skew_sim.rt1.metrics().peers_pq, 1);
        assert_eq!(skew_sim.rt2.metrics().peers_pq, 1);
        assert!(skew_sim
            .rt1
            .primary_epoch_secrets(NodeId::new(2).unwrap())
            .0
            .is_some());
        assert!(skew_sim
            .rt2
            .primary_epoch_secrets(NodeId::new(1).unwrap())
            .0
            .is_some());

        // 11) Gate W2 P1-1: wg interface re-creation under running veerd (zeroed PSK + new ifindex)
        //     must NOT trigger ExternalWriterHalted; must recover cleanly to PQ!
        let mut recre_sim = mk_sim_pair(false);
        let (o1, o2) = recre_sim.step_tick(10 * s);
        recre_sim.deliver(o1, o2, 10 * s);
        assert_eq!(recre_sim.rt1.metrics().peers_pq, 1);
        assert_eq!(recre_sim.rt2.metrics().peers_pq, 1);
        // Simulate `wg-quick down/up` on max while both daemons keep running (ifindex changes + PSK=0).
        recre_sim.wg2.ifindex = 77;
        recre_sim.wg2.psk = [0u8; 32];
        recre_sim.wg2.tx_bytes = 0;
        recre_sim.wg2.hs_tv_sec = None;
        let _ = recre_sim.step_tick(15 * s);
        assert_eq!(recre_sim.rt2.metrics().peers_degraded_zero, 1);
        // Gate W2 Re-Audit N1: S_e must remain intact on live interface re-creation so pair-MAC
        // keeps working seamlessly on healthy transports 2..4!
        assert!(recre_sim
            .rt2
            .primary_epoch_secrets(NodeId::new(1).unwrap())
            .0
            .is_some());
        // Min hits 150 s zero rung (skips absent prev at 135 s per P2-1!).
        recre_sim.wg1.tx_bytes += 500;
        let _ = recre_sim.step_tick(146 * s); // 10 + 136 -> prev absent, must NOT jump to zero early!
        assert_eq!(
            recre_sim.rt1.metrics().ladder_zero,
            0,
            "P2-1: absent prev waits until 150 s"
        );
        recre_sim.wg1.tx_bytes += 500;
        let _ = recre_sim.step_tick(161 * s); // 10 + 151 >= 150 -> zero rung fires!
        assert_eq!(recre_sim.wg1.psk, [0u8; 32]);
        assert_eq!(recre_sim.rt1.metrics().ladder_zero, 1);
        assert!(recre_sim
            .rt1
            .primary_epoch_secrets(NodeId::new(2).unwrap())
            .0
            .is_some());
        // Handshake succeeds under zero -> both rotate cleanly back to PQ (0 external_writer!).
        recre_sim.wg1.hs_tv_sec = Some(1_700_000_200);
        recre_sim.wg2.hs_tv_sec = Some(1_700_000_200);
        let (o1, o2) = recre_sim.step_tick(165 * s);
        recre_sim.deliver(o1, o2, 165 * s);
        assert_eq!(recre_sim.rt2.metrics().rot_external_writer, 0);
        assert_ne!(recre_sim.wg1.psk, [0u8; 32]);
        assert_eq!(recre_sim.wg1.psk, recre_sim.wg2.psk);
        assert_eq!(recre_sim.rt1.metrics().peers_pq, 1);
        assert_eq!(recre_sim.rt2.metrics().peers_pq, 1);

        // 12) Gate W2 P1-2: backward wall-clock step + tx_bytes reset to 0 still advance rotation!
        let k_before_step = recre_sim.wg1.psk;
        recre_sim.wg1.hs_tv_sec = Some(1_699_990_000); // backward clock step!
        recre_sim.wg2.hs_tv_sec = Some(1_699_990_000);
        recre_sim.wg1.tx_bytes = 0; // counter reset!
        let (o1, o2) = recre_sim.step_tick(180 * s);
        recre_sim.deliver(o1, o2, 180 * s);
        assert_ne!(
            recre_sim.wg1.psk, k_before_step,
            "P1-2: backward tv_sec step must trigger rotation"
        );
        assert_eq!(recre_sim.wg1.psk, recre_sim.wg2.psk);

        // 13) Gate W2 P1-3: rebooted host with static non-zero PSK and NO handshake ever still
        //     steps ladder to zero at 150 s / 165 s to break static-vs-zero deadlock!
        let mut static_sim = mk_sim_pair(false);
        static_sim.wg1.psk = [0xdd; 32];
        static_sim.wg2.psk = [0x00; 32];
        static_sim.wg1.hs_tv_sec = None;
        static_sim.wg2.hs_tv_sec = None;
        static_sim.wg1.tx_bytes = 0;
        let _ = static_sim.step_tick(10 * s); // first poll starts stall clock
        let _ = static_sim.step_tick(161 * s); // 10 + 151 >= 150 s -> zero rung fires even with hs=None!
        assert_eq!(
            static_sim.wg1.psk, [0u8; 32],
            "P1-3: static PSK with hs=None must step to zero"
        );
        assert_eq!(static_sim.rt1.metrics().ladder_zero, 1);
    }

    /// Wave 2 PR 5 + Gate W2 P2-13/P2-14 (Invariant S6): Debug output of PqkRuntime and
    /// VerifiedRegistry never contains PSK or pair_mac_key bytes (neither hex nor decimal array).
    #[test]
    fn psk_never_in_debug_logs_state_json() {
        let mut sim = mk_sim_pair(false);
        let (o1, o2) = sim.step_tick(10_000_000_000);
        sim.deliver(o1, o2, 10_000_000_000);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        let psk_hex = encode_hex(&sim.wg1.psk);
        let psk_dec = format!("{:?}", sim.wg1.psk);
        let dbg1 = format!("{:?}", sim.rt1);
        let dbg2 = format!("{:?}", sim.rt2);
        assert!(
            !dbg1.contains(&psk_hex),
            "PSK hex leaked into PqkRuntime Debug"
        );
        assert!(
            !dbg2.contains(&psk_hex),
            "PSK hex leaked into PqkRuntime Debug"
        );
        assert!(
            !dbg1.contains(&psk_dec),
            "PSK decimal array leaked into PqkRuntime Debug"
        );
        assert!(
            !dbg2.contains(&psk_dec),
            "PSK decimal array leaked into PqkRuntime Debug"
        );

        // Gate W2 P2-13: VerifiedRegistry / VerifiedNodeEntry Debug must redact pair_mac_key!
        let pair_key = sim.vr1.pair_mac_key(NodeId::new(2).unwrap()).unwrap();
        let pk_hex = encode_hex(&pair_key);
        let pk_dec = format!("{:?}", pair_key);
        let vr_dbg = format!("{:?}", sim.vr1);
        assert!(
            !vr_dbg.contains(&pk_hex),
            "pair_mac_key hex leaked into VerifiedRegistry Debug"
        );
        assert!(
            !vr_dbg.contains(&pk_dec),
            "pair_mac_key decimal leaked into VerifiedRegistry Debug"
        );
        assert!(vr_dbg.contains("<redacted>"));
    }

    const PQK_S: u64 = 1_000_000_000;

    /// One clean rotation at 10 s; returns the pair and `K1`.
    fn mk_rotated_pair() -> (SimPair, [u8; 32]) {
        let mut sim = mk_sim_pair(false);
        let (o1, o2) = sim.step_tick(10 * PQK_S);
        sim.deliver(o1, o2, 10 * PQK_S);
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        let k1 = sim.wg1.psk;
        (sim, k1)
    }

    impl SimPair {
        /// A new handshake on both sides followed by a full message exchange.
        fn rotate_at(&mut self, t_s: u64) {
            self.wg1.hs_tv_sec = Some(1_700_000_000 + t_s as i64);
            self.wg2.hs_tv_sec = Some(1_700_000_000 + t_s as i64);
            let (o1, o2) = self.step_tick(t_s * PQK_S);
            self.deliver(o1, o2, t_s * PQK_S);
        }

        /// A tick with traffic still flowing and no new handshake.
        fn stall_tick_at(&mut self, t_s: u64) {
            self.wg1.tx_bytes += 500;
            self.wg2.tx_bytes += 500;
            let (o1, o2) = self.step_tick(t_s * PQK_S);
            self.deliver(o1, o2, t_s * PQK_S);
        }

        fn assert_no_external_writer(&self) {
            for rt in [&self.rt1, &self.rt2] {
                assert_eq!(rt.metrics().rot_external_writer, 0);
                assert!(rt
                    .peers
                    .values()
                    .all(|p| p.mode != PqkPeerMode::ExternalWriterHalted));
            }
        }
    }

    #[test]
    fn pqk1_applied_but_err_write_is_confirmed_by_readback() {
        for max_side in [false, true] {
            let (mut sim, k1) = mk_rotated_pair();
            let wg = if max_side { &mut sim.wg2 } else { &mut sim.wg1 };
            wg.applied_err_at_set = Some(2);
            sim.rotate_at(130);
            assert_eq!(sim.wg1.psk, sim.wg2.psk, "max_side={max_side}");
            assert_ne!(sim.wg1.psk, k1, "max_side={max_side}");
            assert_ne!(sim.wg1.psk, [0u8; 32]);
            for m in [sim.rt1.metrics(), sim.rt2.metrics()] {
                assert_eq!(m.rot_ok, 2, "max_side={max_side}");
                assert_eq!(m.rot_nack, 0, "max_side={max_side}");
            }
            sim.assert_no_external_writer();
        }
    }

    #[test]
    fn pqk1_unverified_min_write_recovers_via_prev_rung() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.wg1.applied_err_at_set = Some(2);
        sim.wg1.verify_err_after = 1;
        sim.rotate_at(130);
        sim.wg1.verify_err_left = 0;
        assert_ne!(sim.wg1.psk, k1);
        assert_eq!(sim.wg2.psk, k1);
        sim.stall_tick_at(131);
        sim.stall_tick_at(265);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, k1, "135 s prev rung must restore K_prev");
        assert_eq!(sim.wg2.psk, k1);
        assert_eq!(sim.rt1.metrics().ladder_prev, 1);
    }

    #[test]
    fn pqk1_unverified_max_write_recovers_via_zero_rungs() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.wg2.applied_err_at_set = Some(2);
        sim.wg2.verify_err_after = 1;
        sim.rotate_at(130);
        sim.wg2.verify_err_left = 0;
        assert_eq!(sim.wg1.psk, k1, "min reverts on NACK");
        assert_ne!(sim.wg2.psk, k1);
        sim.stall_tick_at(131);
        sim.stall_tick_at(281);
        sim.stall_tick_at(296);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, [0u8; 32]);
        assert_eq!(sim.wg2.psk, [0u8; 32]);
        sim.rotate_at(300);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        assert_eq!(sim.rt1.metrics().peers_pq, 1);
        assert_eq!(sim.rt2.metrics().peers_pq, 1);
    }

    #[test]
    fn pqk1_unconfirmed_m4_revert_does_not_latch() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.wg2.fail_set = true;
        // min: set #2 installs K2, set #3 is the NACK revert.
        sim.wg1.applied_err_at_set = Some(3);
        sim.wg1.verify_err_after = 1;
        sim.rotate_at(130);
        sim.wg1.verify_err_left = 0;
        assert_eq!(sim.wg1.set_calls, 3);
        assert_eq!(sim.wg1.psk, k1);
        sim.wg2.fail_set = false;
        sim.stall_tick_at(131);
        sim.assert_no_external_writer();
        sim.rotate_at(250);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_ne!(sim.wg1.psk, k1);
    }

    #[test]
    fn pqk1_unconfirmed_prev_rung_write_does_not_latch() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.rt1.fault.drop_m3 = true;
        // Keeps `min` in AwaitingM4 across the 135 s rung, as a forced rotation can.
        sim.rt1.fault.commit_deadline_s = Some(300);
        sim.rotate_at(130);
        assert_ne!(sim.wg1.psk, k1);
        sim.wg1.applied_err_at_set = Some(3);
        sim.wg1.verify_err_after = 1;
        sim.stall_tick_at(265);
        assert_eq!(sim.wg1.set_calls, 3);
        let idle = sim
            .rt1
            .peers
            .values()
            .all(|p| matches!(p.min_phase, MinPhase::Idle));
        sim.wg1.verify_err_left = 0;
        sim.stall_tick_at(266);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, k1);
        assert_eq!(sim.wg2.psk, k1);
        assert!(
            idle,
            "a late M4 must not act on an exchange the ladder is reverting"
        );
    }

    #[test]
    fn pqk1_unapplied_write_error_keeps_old_key() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.wg1.fail_set = true;
        sim.rotate_at(130);
        assert_eq!(sim.wg1.psk, k1);
        sim.wg1.fail_set = false;
        sim.stall_tick_at(131);
        sim.rotate_at(250);
        sim.assert_no_external_writer();
        assert_eq!(sim.wg1.psk, sim.wg2.psk);
        assert_ne!(sim.wg1.psk, k1);
    }

    #[test]
    fn pqk1_unconfirmed_write_still_halts_on_foreign_key() {
        let (mut sim, _) = mk_rotated_pair();
        sim.wg1.applied_err_at_set = Some(2);
        sim.wg1.verify_err_after = 1;
        sim.rotate_at(130);
        sim.wg1.verify_err_left = 0;
        sim.wg1.psk = [0xee; 32];
        sim.stall_tick_at(131);
        sim.stall_tick_at(281);
        assert_eq!(sim.rt1.metrics().rot_external_writer, 1);
        assert_eq!(
            sim.wg1.psk, [0xee; 32],
            "a foreign key is never overwritten"
        );
    }

    /// An M1 whose rotation timed out on `min` reaches `max` after the M1 of the next one.
    #[test]
    fn pqk1_stale_reordered_m1_does_not_replace_newer_held() {
        let (mut sim, k1) = mk_rotated_pair();
        let handshake = |sim: &mut SimPair, t: i64| {
            sim.wg1.hs_tv_sec = Some(1_700_000_000 + t);
            sim.wg2.hs_tv_sec = Some(1_700_000_000 + t);
        };
        handshake(&mut sim, 130);
        let (stale_m1, _) = sim.step_tick(130 * PQK_S);
        assert_eq!(stale_m1.len(), 2);
        let _ = sim.step_tick(142 * PQK_S); // M1 timeout
        handshake(&mut sim, 250);
        let (m1, _) = sim.step_tick(250 * PQK_S);
        let src = SocketAddr::new(sim.ip1, 52040);
        let to_max = |sim: &mut SimPair, pkts: &[PqkOutbound]| -> Vec<PqkOutbound> {
            let mut out = Vec::new();
            for p in pkts {
                out.extend(sim.rt2.handle_rx(
                    src,
                    &p.bytes,
                    250 * PQK_S,
                    &sim.id2,
                    &sim.vr2,
                    &mut sim.wg2,
                ));
            }
            out
        };
        let m2 = to_max(&mut sim, &m1);
        assert_eq!(m2.len(), 2);
        assert!(
            to_max(&mut sim, &stale_m1).is_empty(),
            "stale M1 must be dropped"
        );
        sim.deliver(Vec::new(), m2, 250 * PQK_S);
        assert_eq!(
            sim.wg1.psk, sim.wg2.psk,
            "max must still answer the newer M3"
        );
        assert_ne!(sim.wg1.psk, k1);
        assert_eq!(sim.rt1.metrics().rot_ok, 2);
    }

    /// A foreign key written between `min`'s install and `max`'s NACK: the revert must not
    /// overwrite it. A failed read defers the revert to the 135 s `prev` rung.
    #[test]
    fn pqk1_nack_revert_checks_for_external_writer() {
        for get_fails in [false, true] {
            let (mut sim, k1) = mk_rotated_pair();
            sim.wg2.fail_set = true;
            sim.wg1.hs_tv_sec = Some(1_700_000_130);
            sim.wg2.hs_tv_sec = Some(1_700_000_130);
            let now = 130 * PQK_S;
            let (m1, _) = sim.step_tick(now);
            let (a1, a2) = (
                SocketAddr::new(sim.ip1, 52040),
                SocketAddr::new(sim.ip2, 52040),
            );
            let mut m2 = Vec::new();
            for p in m1 {
                m2.extend(
                    sim.rt2
                        .handle_rx(a1, &p.bytes, now, &sim.id2, &sim.vr2, &mut sim.wg2),
                );
            }
            let mut m3 = Vec::new();
            for p in m2 {
                m3.extend(
                    sim.rt1
                        .handle_rx(a2, &p.bytes, now, &sim.id1, &sim.vr1, &mut sim.wg1),
                );
            }
            let k2 = sim.wg1.psk;
            assert_ne!(k2, k1);
            if get_fails {
                sim.wg1.verify_err_left = 1;
            } else {
                sim.wg1.psk = [0xee; 32];
            }
            sim.deliver(m3, Vec::new(), now);
            assert_eq!(sim.rt1.metrics().rot_nack, 1);
            if get_fails {
                assert_eq!(sim.wg1.psk, k2, "no write without a read");
                sim.assert_no_external_writer();
                sim.stall_tick_at(265);
                assert_eq!(sim.wg1.psk, k1);
            } else {
                assert_eq!(
                    sim.wg1.psk, [0xee; 32],
                    "a foreign key is never overwritten"
                );
                assert_eq!(sim.rt1.metrics().rot_external_writer, 1);
                assert_eq!(sim.rt1.metrics().peers_pq, 0);
            }
        }
    }

    /// First rotation: without an explicit gate the ladder writes zero without reading anything.
    #[test]
    fn pqk1_unsettled_write_blocks_ladder() {
        let mut sim = mk_sim_pair(false);
        sim.wg1.applied_err_at_set = Some(1);
        sim.wg1.verify_err_after = u32::MAX;
        let (o1, o2) = sim.step_tick(10 * PQK_S);
        sim.deliver(o1, o2, 10 * PQK_S);
        assert_eq!(sim.wg1.set_calls, 1);
        sim.stall_tick_at(161);
        assert_eq!(
            sim.wg1.set_calls, 1,
            "no write while the kernel PSK is unknown"
        );
        sim.assert_no_external_writer();
        sim.wg1.verify_err_left = 0;
        sim.stall_tick_at(162);
        assert_eq!(
            sim.wg1.psk, [0u8; 32],
            "the ladder resumes once the state is known"
        );
    }

    /// The write lands on a re-created interface before the 1 s poll has seen the new ifindex.
    #[test]
    fn pqk1_unconfirmed_write_on_new_ifindex_is_not_reset() {
        let (mut sim, k1) = mk_rotated_pair();
        sim.wg1.applied_err_at_set = Some(2);
        sim.wg1.verify_err_after = 1;
        sim.wg1.hs_tv_sec = Some(1_700_000_130);
        sim.wg2.hs_tv_sec = Some(1_700_000_130);
        let (o1, o2) = sim.step_tick(130 * PQK_S);
        sim.wg1.ifindex = 77;
        sim.deliver(o1, o2, 130 * PQK_S);
        assert_ne!(sim.wg1.psk, k1);
        // Not delivered: a follow-up rotation would hide a reset.
        let _ = sim.step_tick(131 * PQK_S);
        assert_eq!(sim.rt1.metrics().peers_degraded_zero, 0);
        sim.assert_no_external_writer();
    }

    /// Both sides on the all-zero rung after one rotation, or with none at all.
    fn mk_zero_rung_pair(rotated: bool) -> SimPair {
        let mut sim = if rotated {
            mk_rotated_pair().0
        } else {
            let mut sim = mk_sim_pair(false);
            // No handshake yet, so no rotation starts.
            sim.wg1.hs_tv_sec = None;
            sim.wg2.hs_tv_sec = None;
            sim.stall_tick_at(10);
            sim
        };
        sim.stall_tick_at(161);
        sim.stall_tick_at(176);
        for (rt, wg) in [(&sim.rt1, &sim.wg1), (&sim.rt2, &sim.wg2)] {
            assert_eq!(wg.psk, [0u8; 32]);
            assert_eq!(rt.metrics().peers_degraded_zero, 1);
            assert!(rt.peers.values().all(|p| p.has_rotated_once == rotated));
        }
        sim
    }

    #[test]
    fn pqk1_foreign_key_after_zero_rung_latches() {
        for (rotated, max_side) in [(true, false), (true, true), (false, false), (false, true)] {
            let ctx = format!("rotated={rotated} max_side={max_side}");
            let mut sim = mk_zero_rung_pair(rotated);
            let wg = if max_side { &mut sim.wg2 } else { &mut sim.wg1 };
            wg.psk = [0xee; 32];
            let sets = (sim.wg1.set_calls, sim.wg2.set_calls);
            for t in [177, 178] {
                sim.stall_tick_at(t);
                let (hit, wg) = if max_side {
                    (&sim.rt2, &sim.wg2)
                } else {
                    (&sim.rt1, &sim.wg1)
                };
                assert_eq!(hit.metrics().rot_external_writer, 1, "{ctx} t={t}");
                assert_eq!(hit.metrics().peers_degraded_zero, 0, "{ctx} t={t}");
                assert_eq!(wg.psk, [0xee; 32], "{ctx} t={t}");
                assert_eq!((sim.wg1.set_calls, sim.wg2.set_calls), sets, "{ctx} t={t}");
            }
        }
    }

    /// The latch must cancel an exchange already in flight: before a first rotation neither
    /// `handle_m2` nor `commit_max_held` reads the kernel, so nothing else protects the key.
    #[test]
    fn pqk1_zero_rung_latch_cancels_inflight_exchange() {
        for max_side in [false, true] {
            let mut sim = mk_zero_rung_pair(false);
            sim.wg1.hs_tv_sec = Some(1_700_000_200);
            sim.wg2.hs_tv_sec = Some(1_700_000_200);
            let now = 200 * PQK_S;
            let (m1, _) = sim.step_tick(now);
            let (a1, a2) = (
                SocketAddr::new(sim.ip1, 52040),
                SocketAddr::new(sim.ip2, 52040),
            );
            let mut m2 = Vec::new();
            for p in m1 {
                m2.extend(
                    sim.rt2
                        .handle_rx(a1, &p.bytes, now, &sim.id2, &sim.vr2, &mut sim.wg2),
                );
            }
            assert!(!m2.is_empty(), "max_side={max_side}");
            // The packets still on the wire when the foreign key is written: M2, or M3 after it.
            let mut outstanding = Vec::new();
            if max_side {
                for p in m2 {
                    outstanding.extend(sim.rt1.handle_rx(
                        a2,
                        &p.bytes,
                        now,
                        &sim.id1,
                        &sim.vr1,
                        &mut sim.wg1,
                    ));
                }
                sim.wg2.psk = [0xee; 32];
            } else {
                outstanding = m2;
                sim.wg1.psk = [0xee; 32];
            }
            assert!(!outstanding.is_empty(), "max_side={max_side}");
            let sets = (sim.wg1.set_calls, sim.wg2.set_calls);
            let _ = sim.step_tick(201 * PQK_S);
            for p in outstanding {
                let _ = if max_side {
                    sim.rt2
                        .handle_rx(a1, &p.bytes, 201 * PQK_S, &sim.id2, &sim.vr2, &mut sim.wg2)
                } else {
                    sim.rt1
                        .handle_rx(a2, &p.bytes, 201 * PQK_S, &sim.id1, &sim.vr1, &mut sim.wg1)
                };
            }
            let (hit, wg) = if max_side {
                (&sim.rt2, &sim.wg2)
            } else {
                (&sim.rt1, &sim.wg1)
            };
            assert_eq!(wg.psk, [0xee; 32], "max_side={max_side}");
            assert_eq!(
                (sim.wg1.set_calls, sim.wg2.set_calls),
                sets,
                "max_side={max_side}"
            );
            assert!(
                hit.peers
                    .values()
                    .all(|p| p.mode == PqkPeerMode::ExternalWriterHalted),
                "max_side={max_side}"
            );
        }
    }

    /// An interface re-created with a static PSK is a reset, not a foreign write over `veerd`'s key.
    #[test]
    fn pqk1_recreated_interface_with_psk_does_not_latch() {
        let mut sim = mk_zero_rung_pair(true);
        sim.wg1.ifindex = 77;
        sim.wg1.psk = [0xee; 32];
        sim.stall_tick_at(177);
        sim.stall_tick_at(178);
        sim.assert_no_external_writer();
    }

    /// `k_cur` is still zero while the kernel may already hold `veerd`'s own new key.
    #[test]
    fn pqk1_unsettled_rotation_from_zero_does_not_latch() {
        let mut sim = mk_zero_rung_pair(true);
        sim.wg1.applied_err_at_set = Some(sim.wg1.set_calls + 1);
        sim.wg1.verify_err_after = u32::MAX;
        sim.rotate_at(300);
        assert_ne!(sim.wg1.psk, [0u8; 32]);
        sim.stall_tick_at(301);
        assert!(sim.rt1.peers.values().all(|p| p.unconfirmed.is_some()));
        sim.assert_no_external_writer();
        sim.wg1.verify_err_left = 0;
        sim.stall_tick_at(302);
        sim.assert_no_external_writer();
        let psk = sim.wg1.psk;
        assert!(sim
            .rt1
            .peers
            .values()
            .all(|p| p.k_cur.as_ref().is_some_and(|k| *k.as_bytes() == psk)));
    }

    fn gate_cfg() -> AgentConfig {
        AgentConfig::from_toml_str(
            r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-pq"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-p"
local_addr = "10.98.0.1"
remote_addr = "10.98.0.2"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "6161616161616161616161616161616161616161616161616161616161616161"
"#,
        )
        .unwrap()
    }

    #[test]
    fn psk_gate_off_disables_runtime() {
        let mut cfg = gate_cfg();
        cfg.wg_pq_psk_enabled = true;
        cfg.wg_write_enabled = true;
        cfg.wg_psk_write_enabled = Some(false);
        assert!(!PqkRuntime::new(&cfg, 1, true).is_enabled());
    }

    #[test]
    fn psk_gate_alone_enables_runtime_without_endpoint_gate() {
        let mut cfg = gate_cfg();
        cfg.wg_pq_psk_enabled = true;
        cfg.wg_psk_write_enabled = Some(true);
        assert!(PqkRuntime::new(&cfg, 1, true).is_enabled());
        assert!(!PqkRuntime::new(&cfg, 1, false).is_enabled());
    }

    /// Node 1 (always `min`) with `n` peers sharing one WireGuard interface.
    struct Hub {
        rt: PqkRuntime,
        id: NodeIdentity,
        vr: VerifiedRegistry,
        dev: BTreeMap<String, WgDeviceInfo>,
        wg: MockWgOps,
    }

    fn mk_hub(n: u16, drain: bool) -> Hub {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let seed = |i: u16| {
            let mut s = [0x33; 32];
            s[..2].copy_from_slice(&i.to_be_bytes());
            s
        };
        let id = NodeIdentity::from_seed(seed(1)).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: (1..=n + 1)
                .map(|i| RegistryNodeRecord {
                    node_id: i,
                    ed25519_pk: encode_hex(&NodeIdentity::from_seed(seed(i)).unwrap().ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                })
                .collect(),
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let n1 = NodeId::new(1).unwrap();
        let vr = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), n1, &id).unwrap();

        let mut toml = format!(
            r#"
wg_write_enabled = true
wg_pq_psk_enabled = true
[identity]
mode = "enforce"
mesh_admin_pk = "{}"
node_key_path = "/tmp/k"
registry_path = "/tmp/r"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-pq"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
            encode_hex(&admin.ed25519_pk())
        );
        toml = format!("wg_pq_drain = {drain}\n{toml}");
        let mut dev = WgDeviceInfo {
            ifindex: 10,
            ifname: "wg-p".into(),
            public_key: Some([0x61; 32]),
            listen_port: 51900,
            peers: BTreeMap::new(),
        };
        for i in 2..=n + 1 {
            let mut pk = [0x62; 32];
            pk[..2].copy_from_slice(&i.to_be_bytes());
            toml.push_str(&format!(
                "[[probe.adjacencies]]\npeer_id = {i}\npeer_name = \"n{i}\"\niface = \"wg-p\"\n\
                 local_addr = \"10.98.0.1\"\nremote_addr = \"10.98.{}.{}\"\nconfigured_mtu = 1420\n\
                 capacity_mbps = 100.0\nwg_public_key = \"{}\"\n",
                1 + i / 256,
                i % 256,
                encode_hex(&pk)
            ));
            dev.peers.insert(
                pk,
                veer_dataplane::WgPeerInfo {
                    public_key: pk,
                    endpoint: None,
                    last_handshake_age_s: None,
                    last_handshake_unix_s: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    persistent_keepalive_s: 0,
                    allowed_ips: Vec::new(),
                    preshared_key_set: false,
                },
            );
        }
        let cfg = AgentConfig::from_toml_str(&toml).unwrap();
        let mut rt = PqkRuntime::new(&cfg, 100, true);
        rt.test_rng_seed = Some(0x1111_2222_3333_4444);
        Hub {
            rt,
            id,
            vr,
            dev: BTreeMap::from([("wg-p".to_string(), dev)]),
            wg: MockWgOps::default(),
        }
    }

    impl Hub {
        fn handshake(&mut self, t_s: u64) {
            for p in self.dev.get_mut("wg-p").unwrap().peers.values_mut() {
                p.last_handshake_unix_s = Some(1_700_000_000 + t_s as i64);
            }
        }

        /// Peers whose M1 was first built on this tick (retransmits keep the older `initiated_ns`).
        fn started(&mut self, t_s: u64) -> Vec<NodeId> {
            let now = t_s * PQK_S;
            self.rt
                .tick(now, &self.dev, &self.id, &self.vr, &mut self.wg);
            self.rt
                .peers
                .values()
                .filter(
                    |p| matches!(&p.min_phase, MinPhase::AwaitingM2(i) if i.initiated_ns == now),
                )
                .map(|p| p.peer_id)
                .collect()
        }

        /// Start count per tick over `ticks` 1 s ticks; asserts every peer starts exactly once.
        fn run_round(&mut self, from_s: u64, ticks: u64) -> Vec<usize> {
            let mut seen = BTreeSet::new();
            let counts = (from_s..from_s + ticks)
                .map(|t| {
                    let s = self.started(t);
                    for p in &s {
                        assert!(seen.insert(*p), "peer {p} started twice in one round");
                    }
                    s.len()
                })
                .collect();
            assert_eq!(seen.len(), self.rt.peers.len(), "every peer rotates");
            counts
        }
    }

    #[test]
    fn pqk_keygen_capped_per_tick() {
        let mut hub = mk_hub(64, false);
        hub.handshake(100);
        let counts = hub.run_round(100, 16);
        assert!(counts.iter().all(|&c| c <= 8), "{counts:?}");
    }

    /// The first handshake may show up long after the first poll (host reboot).
    #[test]
    fn pqk_high_degree_late_first_handshake_is_jittered() {
        let mut hub = mk_hub(32, false);
        for t in 100..130 {
            assert!(hub.started(t).is_empty());
        }
        hub.handshake(130);
        let counts = hub.run_round(130, 10);
        assert!(counts[0] < 8, "start not spread: {counts:?}");
        assert!(counts[8..].iter().all(|&c| c == 0), "{counts:?}");
        // Same node and peers, same schedule.
        let mut again = mk_hub(32, false);
        again.handshake(130);
        assert_eq!(again.run_round(130, 10), counts);
    }

    #[test]
    fn pqk_low_degree_starts_immediately() {
        for n in [2u16, 31] {
            let mut hub = mk_hub(n, false);
            hub.handshake(100);
            assert_eq!(hub.started(100).len(), usize::from(n).min(8));
        }
    }

    #[test]
    fn pqk_later_rekey_capped_without_jitter() {
        let mut hub = mk_hub(32, false);
        hub.handshake(100);
        hub.run_round(100, 10);
        // Past the 12 s M1 timeout of the unanswered first round.
        for t in 110..130 {
            assert!(hub.started(t).is_empty());
        }
        hub.handshake(130);
        assert_eq!(hub.run_round(130, 4), [8, 8, 8, 8]);
    }

    #[test]
    fn pqk_keygen_cap_drains_any_backlog_in_time() {
        for (initiating, cap) in [(0, 8), (256, 8), (257, 9), (1024, 32)] {
            assert_eq!(keygen_cap(initiating), cap);
        }
    }

    #[test]
    fn pqk_start_jitter_is_bounded_and_per_node_peer_transport() {
        let id = |n| NodeId::new(n).unwrap();
        let base = start_jitter_ns(id(1), id(2), 1);
        assert_eq!(base, start_jitter_ns(id(1), id(2), 1));
        assert_ne!(base, start_jitter_ns(id(3), id(2), 1));
        assert_ne!(base, start_jitter_ns(id(1), id(3), 1));
        assert_ne!(base, start_jitter_ns(id(1), id(2), 2));
        assert!((2..=512).all(|p| start_jitter_ns(id(1), id(p), 1) < PQK_START_JITTER_NS));
    }

    #[test]
    fn pqk_drain_high_degree_capped() {
        let mut hub = mk_hub(64, true);
        let counts = hub.run_round(100, 16);
        assert!(counts.iter().all(|&c| c <= 8), "{counts:?}");
    }

    /// Wave 2 PR 5 (Invariant S7): Observe/Simulate/rollback mode (`allow_writes = false`) never calls `set_peer_psk`.
    #[test]
    fn rollback_never_writes_psk() {
        let mut sim = mk_sim_pair(false);
        sim.rt1.allow_writes = false;
        sim.rt1.enabled = false;
        sim.rt2.allow_writes = false;
        sim.rt2.enabled = false;
        let (o1, o2) = sim.step_tick(10_000_000_000);
        sim.deliver(o1, o2, 10_000_000_000);
        assert_eq!(sim.wg1.set_calls, 0);
        assert_eq!(sim.wg2.set_calls, 0);
    }
}
