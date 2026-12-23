// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded model check of the `veer-pqk/1` rotator (`super`). Bounded testing, not a proof.
//!
//! Two real [`PqkRuntime`]s (node 1 = `min`, node 2 = `max`, one transport) run over the mock
//! WireGuard kernel of the scripted tests. A state is forked, never re-implemented.
//!
//! **Fair schedule** (a function of the state): deliver the oldest queued message, else advance
//! 1 s, grow `tx_bytes`, handshake if due and tick both nodes. **Deviations** (each costs one
//! unit of the fault budget `F`): drop / delay / duplicate / split a message, time jumps,
//! one-sided ticks, a backward or colliding wall clock, `veerd` restart, host reboot, interface
//! reset, a foreign PSK write and the four netlink faults of the mock. Delivering a parked
//! datagram (delayed, duplicate copy or remaining fragment) is free: the fault was paid when it
//! was parked.
//!
//! **Search**: every schedule with at most `F` deviations among `H` micro-steps, from each of
//! the roots below (a root is a fixed action prefix that costs nothing). After every node step
//! the safety invariants are checked, and from every distinct state the faults are removed, the
//! parked datagrams arrive and the fair schedule must reconverge within [`MATCH_BOUND_S`] / [`CONVERGE_BOUND_S`].
//!
//! **Model assumptions**: WireGuard re-handshakes 120 s after the last one and only under
//! matching PSKs; datagrams flow only while that session is younger than 180 s; traffic never
//! stops; two nodes, so M1 pacing (jitter, keygen cap) is out of scope, as are `S_e` pair-MAC
//! agreement, registry revocation and `allow_writes = false` (scripted tests).
//!
//! **Scope of the invariants**: a foreign key is only required to latch (and to survive) when it
//! is written while `veerd` holds a key of its own; drain hands the PSK back, so drain roots have
//! no foreign writer. Two open defects are excluded from the search; a `pqk1_model_known_gap_*`
//! test pins the present failure of each, so a change in either fails CI.
//!
//! **A counterexample** prints the root and the deviating action list; replay it with
//! [`World::apply`] in a named regression test.
//!
//! Bounds: CI tier `F = 1, H = 14` over 15 roots (about 23 000 states, a few seconds in a test
//! build); deep tier (`--ignored`, `VEER_PQK_MC_FAULTS` / `VEER_PQK_MC_DEPTH`; CI runs it when a
//! `pqk*.rs` file changes) defaults to `F = 2, H = 14` (about 820 000 states, minutes). `F = 3, H = 7` already exceeds
//! [`STATE_CAP`]. Worst observed recovery equals the two bounds below.

use super::tests::{mk_sim_pair, sim_cfg, MockWgOps, SimPair};
use super::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

const S: u64 = 1_000_000_000;
const REKEY_S: u64 = 120;
const SESSION_S: u64 = 180;
const FOREIGN_PSK: [u8; 32] = [0xee; 32];
/// Recovery: equal PSKs (or a latched, reported reason) within this long after faults stop.
const MATCH_BOUND_S: u64 = 180;
/// Recovery: both sides `Pq` on one non-zero PSK (drain: `Drained` on zero) within this long.
const CONVERGE_BOUND_S: u64 = 200;
/// Recovery step; no two ticks of a node are further apart than this once faults stop.
const RECOVERY_DT_S: u64 = 10;
/// Safety net only: hitting it fails the test, since a truncated search has no statable bound.
const STATE_CAP: usize = 1_500_000;

// ---------------------------------------------------------------------------------------------
// Forking the real state (exhaustive destructuring: a new field is a compile error here).
// ---------------------------------------------------------------------------------------------

fn copy_psk(k: &PskSecret) -> PskSecret {
    PskSecret::from_bytes(*k.as_bytes())
}

fn fork_min(p: &MinPhase) -> MinPhase {
    match p {
        MinPhase::Idle => MinPhase::Idle,
        MinPhase::AwaitingM2(b) => {
            let MinInFlightInit {
                session_id,
                rot_seq,
                flags,
                initiated_ns,
                last_tx_ns,
                x25519_sk,
                mlkem_dk,
                m1_body,
                m1_frags,
            } = &**b;
            MinPhase::AwaitingM2(Box::new(MinInFlightInit {
                session_id: *session_id,
                rot_seq: *rot_seq,
                flags: *flags,
                initiated_ns: *initiated_ns,
                last_tx_ns: *last_tx_ns,
                x25519_sk: x25519_sk.clone(),
                mlkem_dk: mlkem_dk.clone(),
                m1_body: m1_body.clone(),
                m1_frags: m1_frags.clone(),
            }))
        }
        MinPhase::AwaitingM4(b) => {
            let MinInFlightCommit {
                session_id,
                rot_seq,
                flags,
                peer_boot_epoch,
                commit_deadline_ns,
                last_tx_ns,
                m3_not_before_ns,
                k_confirm,
                pending_s_e,
                m3_wire,
            } = &**b;
            MinPhase::AwaitingM4(Box::new(MinInFlightCommit {
                session_id: *session_id,
                rot_seq: *rot_seq,
                flags: *flags,
                peer_boot_epoch: *peer_boot_epoch,
                commit_deadline_ns: *commit_deadline_ns,
                last_tx_ns: *last_tx_ns,
                m3_not_before_ns: *m3_not_before_ns,
                k_confirm: k_confirm.clone(),
                pending_s_e: pending_s_e.clone(),
                m3_wire: m3_wire.clone(),
            }))
        }
    }
}

fn fork_held(h: &MaxHeldPending) -> Box<MaxHeldPending> {
    let MaxHeldPending {
        session_id,
        rot_seq,
        flags,
        peer_boot_epoch,
        held_at_ns,
        k_confirm,
        pending_psk,
        pending_s_e,
        m2_frags,
        delayed_commit,
    } = h;
    Box::new(MaxHeldPending {
        session_id: *session_id,
        rot_seq: *rot_seq,
        flags: *flags,
        peer_boot_epoch: *peer_boot_epoch,
        held_at_ns: *held_at_ns,
        k_confirm: k_confirm.clone(),
        pending_psk: copy_psk(pending_psk),
        pending_s_e: pending_s_e.clone(),
        m2_frags: m2_frags.clone(),
        delayed_commit: *delayed_commit,
    })
}

fn fork_peer(p: &PqkPeerState) -> PqkPeerState {
    let PqkPeerState {
        peer_id,
        tx_id,
        iface,
        remote_ip,
        wg_pk_remote,
        wg_pk_local,
        last_ifindex,
        role,
        mode,
        rot_seq,
        last_committed,
        last_m4_cache,
        last_hs_tv_sec,
        last_hs_advance_mono_ns,
        last_tx_bytes,
        last_tx_grow_mono_ns,
        k_prev,
        k_cur,
        unconfirmed,
        s_e_cur,
        s_e_cur_peer_epoch,
        s_e_prev,
        s_e_prev_peer_epoch,
        s_e_commit_gen,
        last_forced_rot_ns,
        has_rotated_once,
        ladder_rung_level,
        pending_rotation,
        rot_not_before_ns,
        min_phase,
        max_held,
        m1_limiter,
    } = p;
    PqkPeerState {
        peer_id: *peer_id,
        tx_id: *tx_id,
        iface: iface.clone(),
        remote_ip: *remote_ip,
        wg_pk_remote: *wg_pk_remote,
        wg_pk_local: *wg_pk_local,
        last_ifindex: *last_ifindex,
        role: *role,
        mode: *mode,
        rot_seq: *rot_seq,
        last_committed: *last_committed,
        last_m4_cache: last_m4_cache.clone(),
        last_hs_tv_sec: *last_hs_tv_sec,
        last_hs_advance_mono_ns: *last_hs_advance_mono_ns,
        last_tx_bytes: *last_tx_bytes,
        last_tx_grow_mono_ns: *last_tx_grow_mono_ns,
        k_prev: k_prev.as_deref().map(|k| Box::new(copy_psk(k))),
        k_cur: k_cur.as_deref().map(|k| Box::new(copy_psk(k))),
        unconfirmed: unconfirmed.as_ref().map(|u| match u {
            UnconfirmedPsk::Forward(k) => UnconfirmedPsk::Forward(Box::new(copy_psk(k))),
            UnconfirmedPsk::Revert => UnconfirmedPsk::Revert,
        }),
        s_e_cur: s_e_cur.clone(),
        s_e_cur_peer_epoch: *s_e_cur_peer_epoch,
        s_e_prev: s_e_prev.clone(),
        s_e_prev_peer_epoch: *s_e_prev_peer_epoch,
        s_e_commit_gen: *s_e_commit_gen,
        last_forced_rot_ns: *last_forced_rot_ns,
        has_rotated_once: *has_rotated_once,
        ladder_rung_level: *ladder_rung_level,
        pending_rotation: *pending_rotation,
        rot_not_before_ns: *rot_not_before_ns,
        min_phase: fork_min(min_phase),
        max_held: max_held.as_deref().map(fork_held),
        m1_limiter: m1_limiter.clone(),
    }
}

fn fork_rt(rt: &PqkRuntime) -> PqkRuntime {
    let PqkRuntime {
        enabled,
        drain,
        my_id,
        pq_port,
        boot_epoch,
        allow_writes,
        peers,
        ip_to_peer,
        poll_ifaces,
        poll_cursor,
        reassembler,
        metrics,
        fault,
        pair_mac_sync_version,
        test_rng_seed,
    } = rt;
    PqkRuntime {
        enabled: *enabled,
        drain: *drain,
        my_id: *my_id,
        pq_port: *pq_port,
        boot_epoch: *boot_epoch,
        allow_writes: *allow_writes,
        peers: peers.iter().map(|(k, v)| (*k, fork_peer(v))).collect(),
        ip_to_peer: ip_to_peer.clone(),
        poll_ifaces: poll_ifaces.clone(),
        poll_cursor: *poll_cursor,
        reassembler: reassembler.clone(),
        metrics: *metrics,
        fault: fault.clone(),
        pair_mac_sync_version: *pair_mac_sync_version,
        test_rng_seed: *test_rng_seed,
    }
}

// ---------------------------------------------------------------------------------------------
// World
// ---------------------------------------------------------------------------------------------

struct Identities {
    id: [NodeIdentity; 2],
    vr: [VerifiedRegistry; 2],
    ip: [IpAddr; 2],
    cfg: [AgentConfig; 2],
}

/// One logical message (all fragments of a `handle_rx` or `tick` result).
#[derive(Clone)]
struct Msg {
    dst: usize,
    frags: Vec<Vec<u8>>,
}

/// The model's own record of why each node may consider its handshake clock fresh. It is kept
/// independently of `last_hs_advance_mono_ns`, to judge when the all-zero rung is allowed.
#[derive(Clone, Copy, Default)]
struct Ghost {
    fresh_ns: Option<u64>,
    tv: Option<i64>,
    ifindex: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Fair,
    Drop,
    Delay,
    Dup,
    Split,
    Late(usize),
    Jump(u64),
    TickOne(usize),
    ClockBack(usize),
    ClockCollide(usize),
    Restart(usize),
    Reboot(usize),
    IfaceReset(usize),
    Foreign(usize),
    SetFails(usize),
    SetAppliedErr(usize),
    SetUnconfirmed(usize),
    GetFails(usize),
}

struct World {
    ids: Rc<Identities>,
    drain: bool,
    rt: [PqkRuntime; 2],
    wg: [MockWgOps; 2],
    net: VecDeque<Msg>,
    late: Vec<Msg>,
    now_ns: u64,
    /// Time of the last handshake, `None` without a session.
    session_ns: Option<u64>,
    wall_back_s: [i64; 2],
    tv_collide: [bool; 2],
    restarts: u64,
    ghost: [Ghost; 2],
    /// A foreign key was ever written to this node's kernel (only then may it latch).
    foreign_seen: [bool; 2],
    /// ... while `veerd` held a key of its own, so it must neither overwrite it nor miss it.
    foreign_armed: [bool; 2],
    /// Partial fragment each node's reassembler holds: `(session_id, type, frag_idx, at_ns)`.
    partial: [Option<(u64, u8, u8, u64)>; 2],
    /// The peer has held this node's current kernel key at some point.
    shared: [bool; 2],
    /// Also assert the parts of a property that are excluded as known gaps.
    strict: bool,
}

/// What a node step may be judged against.
struct Before {
    psk: [[u8; 32]; 2],
    k_prev: Option<[u8; 32]>,
    k_cur: Option<[u8; 32]>,
    held: Option<(u64, u32)>,
    ladder_zero: u64,
    rot_ok: u64,
}

fn peer(rt: &PqkRuntime) -> &PqkPeerState {
    rt.peers.values().next().expect("one peer transport")
}

impl World {
    fn new(drain: bool) -> Self {
        let SimPair {
            mut rt1,
            mut rt2,
            id1,
            id2,
            vr1,
            vr2,
            mut wg1,
            mut wg2,
            ip1,
            ip2,
        } = mk_sim_pair(drain);
        rt1.fault = PqkFaultConfig::default();
        rt2.fault = PqkFaultConfig::default();
        wg1.ifindex = 10;
        wg2.ifindex = 10;
        Self {
            ids: Rc::new(Identities {
                id: [id1, id2],
                vr: [vr1, vr2],
                ip: [ip1, ip2],
                cfg: [sim_cfg(1, drain), sim_cfg(2, drain)],
            }),
            drain,
            rt: [rt1, rt2],
            wg: [wg1, wg2],
            net: VecDeque::new(),
            late: Vec::new(),
            now_ns: 10 * S,
            session_ns: Some(10 * S),
            wall_back_s: [0; 2],
            tv_collide: [false; 2],
            restarts: 0,
            ghost: [Ghost::default(); 2],
            foreign_seen: [false; 2],
            foreign_armed: [false; 2],
            partial: [None; 2],
            shared: [true; 2],
            strict: false,
        }
    }

    fn fork(&self) -> Self {
        Self {
            ids: Rc::clone(&self.ids),
            drain: self.drain,
            rt: [fork_rt(&self.rt[0]), fork_rt(&self.rt[1])],
            wg: self.wg.clone(),
            net: self.net.clone(),
            late: self.late.clone(),
            now_ns: self.now_ns,
            session_ns: self.session_ns,
            wall_back_s: self.wall_back_s,
            tv_collide: self.tv_collide,
            restarts: self.restarts,
            ghost: self.ghost,
            foreign_seen: self.foreign_seen,
            foreign_armed: self.foreign_armed,
            partial: self.partial,
            shared: self.shared,
            strict: self.strict,
        }
    }

    fn session_live(&self) -> bool {
        self.session_ns
            .is_some_and(|t| self.now_ns - t < SESSION_S * S)
    }

    fn before(&self, n: usize) -> Before {
        let p = peer(&self.rt[n]);
        Before {
            psk: [self.wg[0].psk, self.wg[1].psk],
            k_prev: p.k_prev.as_deref().map(|k| *k.as_bytes()),
            k_cur: p.k_cur.as_deref().map(|k| *k.as_bytes()),
            held: p.max_held.as_ref().map(|h| (h.peer_boot_epoch, h.rot_seq)),
            ladder_zero: self.rt[n].metrics.ladder_zero,
            rot_ok: self.rt[n].metrics.rot_ok,
        }
    }

    /// Safety invariants after `n` handled a datagram or ticked.
    fn check(&mut self, n: usize, b: &Before, iface_changed: bool) -> Result<(), String> {
        let rt = &self.rt[n];
        let p = peer(rt);
        let own = self.wg[n].psk;
        let other = self.wg[1 - n].psk;
        let halted = p.mode == PqkPeerMode::ExternalWriterHalted;

        if !self.foreign_seen[n] && (halted || rt.metrics.rot_external_writer != 0) {
            return Err(format!("S1 node{}: external_writer without one", n + 1));
        }
        if self.foreign_armed[n] && b.psk[n] == FOREIGN_PSK && own != FOREIGN_PSK {
            return Err(format!("F1 node{}: foreign key overwritten", n + 1));
        }
        // S2: once a rotation completed, the process knows what the kernel may hold.
        if p.has_rotated_once && !iface_changed && own != [0u8; 32] && own != FOREIGN_PSK {
            let is = |k: Option<&PskSecret>| k.is_some_and(|k| *k.as_bytes() == own);
            let pending = match &p.unconfirmed {
                Some(UnconfirmedPsk::Forward(k)) => Some(&**k),
                Some(UnconfirmedPsk::Revert) => p.k_prev.as_deref(),
                None => None,
            };
            // A re-created interface that the 1 s poll has not seen yet still has the old state.
            let unpolled = p.last_ifindex != Some(self.wg[n].ifindex);
            if !unpolled && !is(p.k_cur.as_deref()) && !is(pending) {
                return Err(format!("S2 node{}: kernel holds a key veerd forgot", n + 1));
            }
        }
        if self.drain && p.mode == PqkPeerMode::Drained && b.psk[n] != own && own != [0u8; 32] {
            return Err(format!("S4 node{}: non-zero write after Drained", n + 1));
        }
        // S6: the all-zero rung only after its full stall time.
        if let Some(fresh) = self.ghost[n].fresh_ns {
            let min_ns = if n == 0 {
                PQK_LADDER_MIN_ZERO_NS
            } else {
                PQK_LADDER_MAX_ZERO_NS
            };
            if rt.metrics.ladder_zero > b.ladder_zero && self.now_ns - fresh < min_ns {
                return Err(format!(
                    "S6 node{}: zero rung after {} s",
                    n + 1,
                    (self.now_ns - fresh) / S
                ));
            }
        }
        // S7: while the revert to `k_prev` is what would repair a mismatch, keep it. A revert
        // is what repairs it only if the peer never held the key that replaced `k_prev`.
        if let Some(prev) = b.k_prev {
            let needed = prev == b.psk[1 - n] && b.psk[n] != b.psk[1 - n] && !self.shared[n];
            let kept = p.k_prev.as_deref().is_some_and(|k| *k.as_bytes() == prev);
            // KNOWN GAP, excluded here and pinned by the test
            // `pqk1_model_known_gap_newer_rotation_drops_needed_k_prev`: `handle_m2` moves a
            // never-shared `k_cur` into `k_prev`.
            let newer_rotation = own != b.psk[n]
                && b.k_cur.is_some()
                && p.k_prev.as_deref().map(|k| *k.as_bytes()) == b.k_cur;
            if needed
                && (self.strict || !newer_rotation)
                && own != other
                && !kept
                && !halted
                && !iface_changed
                && rt.metrics.ladder_zero == b.ladder_zero
            {
                return Err(format!(
                    "S7 node{}: k_prev lost while a revert needs it",
                    n + 1
                ));
            }
        }
        // T1: a held session is only replaced by a newer rotation of the same peer boot.
        if let (Some((epoch, seq)), Some(h)) = (b.held, p.max_held.as_ref()) {
            if h.peer_boot_epoch == epoch && h.rot_seq < seq {
                return Err(format!(
                    "T1 node{}: held rot_seq {seq} displaced by older {}",
                    n + 1,
                    h.rot_seq
                ));
            }
        }
        if own != b.psk[n] {
            self.shared[n] = false;
        }
        if own == other {
            self.shared = [true; 2];
        }
        if rt.metrics.rot_ok > b.rot_ok {
            self.ghost[n].fresh_ns = Some(self.now_ns);
        }
        Ok(())
    }

    fn after_writes(&mut self, n: usize, set_calls_before: u64) {
        if self.wg[n].set_calls > set_calls_before {
            self.wg[n].fail_set = false;
        }
    }

    fn enqueue(&mut self, from: usize, out: Vec<PqkOutbound>) {
        if !out.is_empty() {
            self.net.push_back(Msg {
                dst: 1 - from,
                frags: out.into_iter().map(|o| o.bytes).collect(),
            });
        }
    }

    /// Feeds `msg` to its destination; lost without a live WireGuard session.
    fn deliver(&mut self, msg: Msg) -> Result<(), String> {
        if !self.session_live() {
            return Ok(());
        }
        let n = msg.dst;
        let src = SocketAddr::new(self.ids.ip[1 - n], 52040);
        for frag in &msg.frags {
            let (hdr, _) = PqkHeader::decode(frag).expect("own datagram");
            if hdr.frag_cnt > 1 {
                let key = (hdr.session_id, hdr.msg_type as u8);
                self.partial[n] = match self.partial[n] {
                    Some((s, t, i, at))
                        if (s, t) == key
                            && i != hdr.frag_idx
                            && self.now_ns - at <= veer_common::PQK_REASSEMBLY_TIMEOUT_NS =>
                    {
                        None
                    }
                    _ => Some((key.0, key.1, hdr.frag_idx, self.now_ns)),
                };
            }
            let before = self.before(n);
            let sets = self.wg[n].set_calls;
            let out = self.rt[n].handle_rx(
                src,
                frag,
                self.now_ns,
                &self.ids.id[n],
                &self.ids.vr[n],
                &mut self.wg[n],
            );
            self.after_writes(n, sets);
            self.enqueue(n, out);
            self.check(n, &before, false)?;
        }
        Ok(())
    }

    /// Advances time by `dt_s`, handshakes if due and ticks `nodes`.
    fn step(&mut self, dt_s: u64, nodes: &[usize]) -> Result<(), String> {
        self.now_ns += dt_s * S;
        for &n in nodes {
            self.wg[n].tx_bytes += 500;
        }
        let due = self
            .session_ns
            .is_none_or(|t| self.now_ns - t >= REKEY_S * S);
        if due && self.wg[0].psk == self.wg[1].psk {
            self.session_ns = Some(self.now_ns);
            for n in 0..2 {
                if std::mem::take(&mut self.tv_collide[n]) && self.wg[n].hs_tv_sec.is_some() {
                    continue;
                }
                self.wg[n].hs_tv_sec =
                    Some(1_700_000_000 + (self.now_ns / S) as i64 - self.wall_back_s[n]);
            }
        }
        for &n in nodes {
            self.tick(n)?;
        }
        Ok(())
    }

    fn tick(&mut self, n: usize) -> Result<(), String> {
        let mut cache = BTreeMap::new();
        self.rt[n].poll_wg_devices(&mut self.wg[n], &mut cache);
        let ifindex = self.wg[n].ifindex;
        let g = &mut self.ghost[n];
        let new_iface = g.ifindex != 0 && g.ifindex != ifindex;
        // A rotation can complete on a re-created interface before the poll; that is no reset.
        let iface_reset = new_iface && self.wg[n].psk == [0u8; 32];
        if iface_reset {
            g.tv = None;
        }
        let tv = self.wg[n].hs_tv_sec;
        if g.fresh_ns.is_none() || iface_reset || (tv.is_some() && tv != g.tv) {
            g.fresh_ns = Some(self.now_ns);
        }
        g.tv = tv.or(g.tv);
        g.ifindex = ifindex;

        let before = self.before(n);
        let sets = self.wg[n].set_calls;
        let out = self.rt[n].tick(
            self.now_ns,
            &cache,
            &self.ids.id[n],
            &self.ids.vr[n],
            &mut self.wg[n],
        );
        self.after_writes(n, sets);
        self.enqueue(n, out);
        self.check(n, &before, new_iface)
    }

    fn restart(&mut self, n: usize) {
        self.restarts += 1;
        let mut rt = PqkRuntime::new(&self.ids.cfg[n], 1000 * self.restarts + n as u64, true);
        rt.test_rng_seed = Some(self.restarts.wrapping_mul(0x0123_4567_89ab_cdef) + n as u64);
        rt.fault = PqkFaultConfig::default();
        self.rt[n] = rt;
        self.ghost[n] = Ghost::default();
        self.partial[n] = None;
        self.foreign_armed[n] = false;
    }

    fn reset_iface(&mut self, n: usize) {
        self.wg[n].psk = [0u8; 32];
        self.shared[n] = self.wg[0].psk == self.wg[1].psk;
        self.wg[n].ifindex += 1;
        self.wg[n].tx_bytes = 0;
        self.wg[n].hs_tv_sec = None;
        self.session_ns = None;
        self.foreign_armed[n] = false;
    }

    fn apply(&mut self, act: Act) -> Result<(), String> {
        match act {
            Act::Fair => match self.net.pop_front() {
                Some(m) => self.deliver(m)?,
                None => self.step(1, &[0, 1])?,
            },
            Act::Drop => {
                self.net.pop_front();
            }
            Act::Delay => self.late.extend(self.net.pop_front()),
            Act::Dup => {
                if let Some(m) = self.net.pop_front() {
                    self.late.push(m.clone());
                    self.deliver(m)?;
                }
            }
            Act::Split => {
                if let Some(mut m) = self.net.pop_front() {
                    let rest = m.frags.split_off(1);
                    self.late.push(Msg {
                        dst: m.dst,
                        frags: rest,
                    });
                    self.deliver(m)?;
                }
            }
            Act::Late(i) => {
                let m = self.late.remove(i);
                self.deliver(m)?;
            }
            Act::Jump(s) => self.step(s, &[0, 1])?,
            Act::TickOne(n) => self.step(1, &[n])?,
            Act::ClockBack(n) => {
                self.wall_back_s[n] += 3600;
                let epoch = self.rt[n].boot_epoch + 1;
                self.rt[n].set_boot_epoch(epoch);
            }
            Act::ClockCollide(n) => self.tv_collide[n] = true,
            Act::Restart(n) => self.restart(n),
            Act::Reboot(n) => {
                self.reset_iface(n);
                self.restart(n);
            }
            Act::IfaceReset(n) => self.reset_iface(n),
            Act::Foreign(n) => {
                let p = peer(&self.rt[n]);
                self.foreign_armed[n] = p.has_rotated_once
                    && p.k_cur.is_some()
                    && p.last_ifindex == Some(self.wg[n].ifindex);
                self.foreign_seen[n] = true;
                self.wg[n].psk = FOREIGN_PSK;
                self.shared[n] = self.wg[0].psk == self.wg[1].psk;
            }
            Act::SetFails(n) => self.wg[n].fail_set = true,
            Act::SetAppliedErr(n) => {
                self.wg[n].applied_err_at_set = Some(self.wg[n].set_calls + 1);
                self.wg[n].verify_err_after = 0;
            }
            Act::SetUnconfirmed(n) => {
                self.wg[n].applied_err_at_set = Some(self.wg[n].set_calls + 1);
                self.wg[n].verify_err_after = 1;
            }
            Act::GetFails(n) => self.wg[n].verify_err_left = 1,
        }
        Ok(())
    }

    fn deviations(&self) -> Vec<Act> {
        let mut v = Vec::new();
        if let Some(head) = self.net.front() {
            v.extend([Act::Drop, Act::Delay, Act::Dup]);
            if head.frags.len() > 1 {
                v.push(Act::Split);
            }
        }
        v.extend([2, 12, 65, 70, 120, 135, 150, 165, 180].map(Act::Jump));
        for n in 0..2 {
            v.extend([
                Act::TickOne(n),
                Act::ClockBack(n),
                Act::ClockCollide(n),
                Act::Restart(n),
                Act::Reboot(n),
                Act::IfaceReset(n),
                Act::SetFails(n),
                Act::SetAppliedErr(n),
                Act::SetUnconfirmed(n),
                Act::GetFails(n),
            ]);
            // KNOWN GAP, excluded here and pinned by the test
            // `pqk1_model_known_gap_foreign_key_after_zero_rung`: after the zero rung nothing
            // reads the kernel again until the next handshake.
            // Drain hands the PSK back to the operator, so no foreign-key property covers it.
            if !self.drain
                && self.wg[n].psk != FOREIGN_PSK
                && peer(&self.rt[n]).ladder_rung_level < 2
            {
                v.push(Act::Foreign(n));
            }
        }
        v
    }

    fn clear_faults(&mut self) {
        self.tv_collide = [false; 2];
        for w in &mut self.wg {
            w.fail_set = false;
            w.applied_err_at_set = None;
            w.verify_err_left = 0;
        }
    }

    fn halted(&self, n: usize) -> bool {
        peer(&self.rt[n]).mode == PqkPeerMode::ExternalWriterHalted
    }

    /// A mismatch with a latched and reported reason, which only a foreign key may cause.
    fn latched(&self) -> bool {
        (0..2).any(|n| self.halted(n) && self.rt[n].metrics.rot_external_writer > 0)
    }

    fn matched(&self) -> bool {
        (self.wg[0].psk == self.wg[1].psk && !self.foreign_unnoticed()) || self.latched()
    }

    fn foreign_unnoticed(&self) -> bool {
        (0..2).any(|n| self.foreign_armed[n] && !self.halted(n))
    }

    fn converged(&self) -> bool {
        if self.latched() {
            // The same foreign key on both sides is a working link that one side may not report.
            return self.wg[0].psk == self.wg[1].psk || !self.foreign_unnoticed();
        }
        let (a, b) = (self.wg[0].psk, self.wg[1].psk);
        if a != b || self.foreign_unnoticed() {
            return false;
        }
        if self.drain {
            // A restarted node never completes a second drain against a `Drained` peer.
            a == [0u8; 32]
                && self
                    .rt
                    .iter()
                    .any(|rt| peer(rt).mode == PqkPeerMode::Drained)
        } else {
            a != [0u8; 32] && self.rt.iter().all(|rt| peer(rt).mode == PqkPeerMode::Pq)
        }
    }

    // -----------------------------------------------------------------------------------------
    // Canonical fingerprint: secrets and session ids by first appearance, times as ages.
    // -----------------------------------------------------------------------------------------

    fn fingerprint(&self) -> [u8; 32] {
        let mut f = Fp::default();
        let age = |t: u64| {
            if t == 0 {
                u64::MAX
            } else {
                // Past the longest threshold (180 s) all ages behave alike.
                (self.now_ns.saturating_sub(t) / S).min(200)
            }
        };
        let until = |t: u64| (t.saturating_sub(self.now_ns) / S).min(200);
        f.key(&[0u8; 32]);
        f.key(&FOREIGN_PSK);
        for n in 0..2 {
            let rt = &self.rt[n];
            let w = &self.wg[n];
            let p = peer(rt);
            let min_seq = i64::from(peer(&self.rt[0]).rot_seq);
            let seq = |s: u32| i64::from(s) - min_seq;
            let epoch = |e: u64| e == self.rt[1 - n].boot_epoch;
            f.key(&w.psk);
            f.put((
                w.ifindex == p.last_ifindex.unwrap_or(0),
                w.hs_tv_sec.is_some(),
                w.hs_tv_sec == p.last_hs_tv_sec,
                w.tx_bytes == p.last_tx_bytes,
                w.fail_set,
                w.applied_err_at_set.map(|at| at > w.set_calls),
                w.verify_err_after,
                w.verify_err_left,
            ));
            f.put((p.wg_pk_local.is_some(), p.mode as u8, p.has_rotated_once));
            f.put(p.last_hs_tv_sec.is_some());
            f.put((p.ladder_rung_level, p.pending_rotation));
            f.put((
                age(p.last_hs_advance_mono_ns),
                age(p.last_tx_grow_mono_ns).min(11),
                p.rot_not_before_ns.map(until),
                age(p.m1_limiter.last_ns).min(20),
                p.m1_limiter.tokens / S,
            ));
            for k in [&p.k_prev, &p.k_cur] {
                match k {
                    Some(k) => f.key(k.as_bytes()),
                    None => f.put(u8::MAX),
                }
            }
            match &p.unconfirmed {
                Some(UnconfirmedPsk::Forward(k)) => f.key(k.as_bytes()),
                Some(UnconfirmedPsk::Revert) => f.put(1u8),
                None => f.put(0u8),
            }
            match &p.min_phase {
                MinPhase::Idle => f.put(0u8),
                MinPhase::AwaitingM2(i) => {
                    f.sid(i.session_id);
                    f.put((1u8, seq(i.rot_seq), age(i.initiated_ns), age(i.last_tx_ns)));
                }
                MinPhase::AwaitingM4(c) => {
                    f.sid(c.session_id);
                    f.put((2u8, seq(c.rot_seq), epoch(c.peer_boot_epoch)));
                    f.put((until(c.commit_deadline_ns), age(c.last_tx_ns)));
                }
            }
            match &p.max_held {
                Some(h) => {
                    f.sid(h.session_id);
                    f.key(h.pending_psk.as_bytes());
                    f.put((seq(h.rot_seq), epoch(h.peer_boot_epoch), age(h.held_at_ns)));
                }
                None => f.put(u8::MAX),
            }
            match p.last_committed {
                Some((sid, s)) => {
                    f.sid(sid);
                    f.put(seq(s));
                }
                None => f.put(u8::MAX),
            }
            match &p.last_m4_cache {
                Some((sid, s, wire)) => {
                    f.sid(*sid);
                    f.put((seq(*s), wire[veer_common::PQK_HEADER_LEN + 4]));
                }
                None => f.put(u8::MAX),
            }
            match self.partial[n] {
                Some((sid, t, i, at)) if self.now_ns - at <= 2 * S => {
                    f.sid(sid);
                    f.put((t, i, age(at)));
                }
                _ => f.put(u8::MAX),
            }
            let g = self.ghost[n];
            f.put((
                g.fresh_ns.map(age),
                self.foreign_seen[n],
                self.foreign_armed[n],
                self.tv_collide[n],
                self.shared[n],
                rt.metrics.rot_external_writer > 0,
            ));
        }
        for (tag, msgs) in [
            (0u8, self.net.iter().collect::<Vec<_>>()),
            (1u8, self.late.iter().collect()),
        ] {
            f.put((tag, msgs.len()));
            for m in msgs {
                f.put((m.dst, m.frags.len()));
                for frag in &m.frags {
                    let (h, payload) = PqkHeader::decode(frag).expect("own datagram");
                    f.sid(h.session_id);
                    f.put((h.msg_type as u8, h.frag_idx, h.flags));
                    if h.frag_idx == 0 {
                        // Every body starts with `rot_seq`; a late M1 is also judged by epoch.
                        let seq = u32::from_be_bytes(payload[..4].try_into().unwrap());
                        f.put(i64::from(seq) - i64::from(peer(&self.rt[0]).rot_seq));
                        match h.msg_type {
                            PqkMsgType::Init => {
                                let epoch = u64::from_be_bytes(payload[4..12].try_into().unwrap());
                                f.put(epoch == self.rt[0].boot_epoch);
                            }
                            PqkMsgType::Ack => f.put(payload[4]),
                            PqkMsgType::Resp | PqkMsgType::Commit => {}
                        }
                    }
                }
            }
        }
        f.put(self.drain);
        f.put(self.session_ns.map(|t| age(t).min(SESSION_S)));
        *blake3::hash(&f.bytes).as_bytes()
    }
}

#[derive(Default)]
struct Fp {
    bytes: Vec<u8>,
    keys: Vec<[u8; 32]>,
    sids: Vec<u64>,
}

impl Fp {
    fn put(&mut self, v: impl std::fmt::Debug) {
        use std::io::Write;
        write!(self.bytes, "{v:?};").unwrap();
    }

    fn key(&mut self, k: &[u8; 32]) {
        let i = self.keys.iter().position(|x| x == k).unwrap_or_else(|| {
            self.keys.push(*k);
            self.keys.len() - 1
        });
        self.put(("k", i));
    }

    fn sid(&mut self, sid: u64) {
        let i = self.sids.iter().position(|&x| x == sid).unwrap_or_else(|| {
            self.sids.push(sid);
            self.sids.len() - 1
        });
        self.put(("s", i));
    }
}

// ---------------------------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------------------------

/// Action prefixes the search starts from; they spend no fault budget.
fn roots() -> Vec<(&'static str, bool, Vec<Act>)> {
    use Act::*;
    // One fair rotation: a tick, then M1..M4.
    let committed = [Fair; 5];
    let with = |tail: &[Act]| [&committed[..], tail].concat();
    vec![
        ("boot", false, vec![]),
        ("awaiting_m2", false, with(&[Jump(120)])),
        ("awaiting_m4", false, with(&[Jump(120), Fair, Fair])),
        (
            "unconfirmed_max",
            false,
            with(&[SetUnconfirmed(1), Jump(120), Fair, Fair, Fair, Fair]),
        ),
        (
            "unconfirmed_min",
            false,
            with(&[SetUnconfirmed(0), Jump(120), Fair, Fair, Fair, Fair]),
        ),
        // The M1 of a timed-out rotation is still in the network when the next one starts.
        (
            "stale_m1",
            false,
            with(&[Jump(120), Delay, Jump(12), Jump(120)]),
        ),
        // The same for the other messages and for a second fragment.
        (
            "stale_m2",
            false,
            with(&[Jump(120), Fair, Delay, Jump(12), Jump(120)]),
        ),
        (
            "stale_m3",
            false,
            with(&[Jump(120), Fair, Fair, Delay, Jump(65), Jump(70), Fair]),
        ),
        (
            "stale_m4",
            false,
            with(&[Jump(120), Fair, Fair, Fair, Delay, Jump(65), Jump(120)]),
        ),
        (
            "split_m1",
            false,
            with(&[Jump(120), Split, Jump(12), Jump(120)]),
        ),
        (
            "m3_lost",
            false,
            with(&[Jump(120), Fair, Fair, Drop, Jump(65)]),
        ),
        (
            "nack",
            false,
            with(&[SetFails(1), Jump(120), Fair, Fair, Fair]),
        ),
        ("degraded", false, with(&[IfaceReset(1), Fair, Jump(150)])),
        ("drain_boot", true, vec![]),
        ("drain_awaiting_m4", true, vec![Fair, Fair, Fair]),
    ]
}

#[derive(Default)]
struct Search {
    /// Best `(remaining depth, remaining faults)` each state was expanded with.
    visited: HashMap<[u8; 32], Vec<(u32, u32)>>,
    /// States known to recover: fingerprint -> `(seconds to match, seconds to converge)`.
    recovers: HashMap<[u8; 32], (u64, u64)>,
    states: HashSet<[u8; 32]>,
    transitions: u64,
    worst: (u64, u64),
    trace: Vec<Act>,
}

impl Search {
    /// Removes all faults from a fork of `w` and runs the fair schedule until it converges.
    fn recover(&mut self, w: &World) -> Result<(), String> {
        let mut w = w.fork();
        w.clear_faults();
        // Parked datagrams are late, not lost: they arrive behind whatever is already queued.
        if !w.late.is_empty() {
            while let Some(m) = w.net.pop_front() {
                w.deliver(m)?;
            }
            for m in std::mem::take(&mut w.late) {
                w.deliver(m)?;
            }
        }
        let start = w.now_ns;
        let mut path = Vec::new();
        let mut matched_at = None;
        let (to_match, to_converge) = loop {
            let t = (w.now_ns - start) / S;
            let fp = w.fingerprint();
            if let Some(&(m, c)) = self.recovers.get(&fp) {
                break (matched_at.unwrap_or(t + m), t + c);
            }
            if matched_at.is_none() && w.matched() {
                matched_at = Some(t);
            }
            if w.converged() {
                break (matched_at.unwrap_or(t), t);
            }
            path.push((fp, t, matched_at.is_some()));
            if t >= CONVERGE_BOUND_S || (matched_at.is_none() && t >= MATCH_BOUND_S) {
                return Err(format!(
                    "R{} no recovery after {t} s: psk_equal={} modes={:?}/{:?}",
                    if matched_at.is_none() { 1 } else { 2 },
                    w.wg[0].psk == w.wg[1].psk,
                    peer(&w.rt[0]).mode,
                    peer(&w.rt[1]).mode,
                ));
            }
            while let Some(m) = w.net.pop_front() {
                w.deliver(m)?;
            }
            w.step(RECOVERY_DT_S, &[0, 1])?;
        };
        if to_match > MATCH_BOUND_S || to_converge > CONVERGE_BOUND_S {
            return Err(format!(
                "R recovery took {to_match} / {to_converge} s to match / converge"
            ));
        }
        self.worst = (self.worst.0.max(to_match), self.worst.1.max(to_converge));
        for (fp, t, was_matched) in path {
            let m = if was_matched {
                0
            } else {
                to_match.saturating_sub(t)
            };
            self.recovers.insert(fp, (m, to_converge - t));
        }
        Ok(())
    }

    fn visit(&mut self, w: &World, depth: u32, faults: u32) -> Result<(), String> {
        let fp = w.fingerprint();
        if self.states.insert(fp) {
            if self.states.len() > STATE_CAP {
                return Err("state cap hit: the search would be truncated".into());
            }
            self.recover(w)
                .map_err(|e| format!("in recovery from this state: {e}"))?;
        }
        if depth == 0 {
            return Ok(());
        }
        let seen = self.visited.entry(fp).or_default();
        if seen.iter().any(|&(d, f)| d >= depth && f >= faults) {
            return Ok(());
        }
        seen.push((depth, faults));
        let deviations = if faults > 0 {
            w.deviations()
        } else {
            Vec::new()
        };
        let late = (0..w.late.len()).map(Act::Late);
        for act in std::iter::once(Act::Fair).chain(late).chain(deviations) {
            let mut child = w.fork();
            self.transitions += 1;
            self.trace.push(act);
            child.apply(act)?;
            let cost = u32::from(!matches!(act, Act::Fair | Act::Late(_)));
            self.visit(&child, depth - 1, faults - cost)?;
            self.trace.pop();
        }
        Ok(())
    }
}

/// Explores every root. Returns the first counterexample as a pasteable trace.
fn explore(
    faults: u32,
    depth: u32,
    seed: impl Fn(&mut World),
    search: &mut Search,
) -> Result<(), String> {
    for (name, drain, prefix) in roots() {
        let mut w = World::new(drain);
        seed(&mut w);
        search.trace.clear();
        search.visited.clear();
        search.recovers.clear();
        let fail = |e: String, t: &[Act]| format!("root `{name}` {prefix:?} then {t:?}: {e}");
        for &act in &prefix {
            w.apply(act).map_err(|e| fail(e, &[]))?;
        }
        if let Err(e) = search.visit(&w, depth, faults) {
            return Err(fail(e, &search.trace));
        }
    }
    Ok(())
}

fn run_search(faults: u32, depth: u32, min_states: usize) {
    let t0 = std::time::Instant::now();
    let mut search = Search::default();
    let result = explore(faults, depth, |_| {}, &mut search);
    println!(
        "pqk1 model: F={faults} H={depth} roots={} states={} transitions={} \
         worst match/converge={}/{} s in {:.1?}",
        roots().len(),
        search.states.len(),
        search.transitions,
        search.worst.0,
        search.worst.1,
        t0.elapsed()
    );
    if let Err(e) = result {
        panic!("{e}");
    }
    assert!(search.states.len() >= min_states, "search space collapsed");
}

#[test]
fn pqk1_model_check_bounded() {
    run_search(1, 14, 20_000);
}

#[test]
#[ignore = "deep tier: minutes; bounds from VEER_PQK_MC_FAULTS / VEER_PQK_MC_DEPTH"]
fn pqk1_model_check_deep() {
    let env = |k: &str, d: u32| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    run_search(
        env("VEER_PQK_MC_FAULTS", 2),
        env("VEER_PQK_MC_DEPTH", 14),
        8_000,
    );
}

/// Open defect, awaiting a design decision. A foreign key written after the all-zero rung and
/// before the next handshake keeps the peers mismatched for good: the ladder is exhausted and no
/// rotation starts without a handshake, so `external_writer` never latches and the peer keeps
/// reporting `degraded_zero`. Closing it means re-reading the kernel PSK of a degraded peer on
/// some cadence, which changes what a silent peer costs.
#[test]
fn pqk1_model_known_gap_foreign_key_after_zero_rung() {
    let (_, _, prefix) = roots()
        .into_iter()
        .find(|(name, _, _)| *name == "degraded")
        .unwrap();
    let mut w = World::new(false);
    for act in prefix.into_iter().chain([Act::Foreign(0)]) {
        w.apply(act).unwrap();
    }
    assert_eq!(peer(&w.rt[0]).ladder_rung_level, 2);
    // Today's failure, pinned. Once the gap is closed: assert recovery and drop the exclusion.
    assert_eq!(
        Search::default().recover(&w),
        Err("R1 no recovery after 180 s: psk_equal=false \
             modes=DegradedZero/DegradedZero"
            .to_string())
    );
}

/// Open defect, awaiting a design decision. `min` installs a key that `max` never takes (here an
/// unconfirmed write, then `max` reboots) and a rotation already pending starts over it, so
/// `k_prev` becomes that key instead of the one `max` holds. If this rotation also loses its M3,
/// the 135 s `prev` rung is useless and the pair recovers only through the all-zero rungs.
/// Recovery stays bounded. `min` cannot tell a lost M3 from a lost M4, so keeping the right key
/// needs either a second retained key or a rule for when `k_cur` counts as confirmed.
#[test]
fn pqk1_model_known_gap_newer_rotation_drops_needed_k_prev() {
    use Act::*;
    let (_, _, prefix) = roots()
        .into_iter()
        .find(|(name, _, _)| *name == "degraded")
        .unwrap();
    let tail = [
        Fair,
        Fair,
        SetUnconfirmed(0),
        Reboot(1),
        Fair,
        Fair,
        Fair,
        Fair,
        Fair,
    ];
    let run = |strict| {
        let mut w = World::new(false);
        w.strict = strict;
        for act in prefix.iter().copied().chain(tail) {
            w.apply(act).unwrap();
        }
        Search::default().recover(&w)
    };
    // Today's failure, pinned. Once the gap is closed: assert `Ok` and drop the exclusion.
    assert_eq!(
        run(true),
        Err("S7 node1: k_prev lost while a revert needs it".to_string())
    );
    // Recovery itself stays bounded.
    assert_eq!(run(false), Ok(()));
}

/// The `stale_*` and `split_*` roots must hold a parked datagram while a later rotation is in
/// flight, or they search nothing.
#[test]
fn pqk1_model_late_roots_are_live() {
    let mut seen = 0;
    for (name, drain, prefix) in roots() {
        if !name.starts_with("stale_") && !name.starts_with("split_") {
            continue;
        }
        seen += 1;
        let mut w = World::new(drain);
        for act in prefix {
            w.apply(act).unwrap();
        }
        let sid = |m: &Msg| PqkHeader::decode(&m.frags[0]).unwrap().0.session_id;
        assert_eq!(w.late.len(), 1, "{name}");
        assert!(w.session_live(), "{name}");
        let parked = sid(&w.late[0]);
        assert!(w.net.iter().any(|m| sid(m) != parked), "{name}");
    }
    assert_eq!(seen, 5);
}

/// A fork must behave exactly like the original, down to the bytes it sends.
#[test]
fn pqk1_model_fork_is_faithful() {
    use Act::*;
    let mut a = World::new(false);
    let script = [
        Fair,
        Fair,
        Fair,
        Fair,
        Fair,
        Jump(120),
        Split,
        Late(0),
        Fair,
        Fair,
        Restart(1),
        Jump(150),
    ];
    for (i, &act) in script.iter().enumerate() {
        let mut b = a.fork();
        a.apply(act).unwrap();
        b.apply(act).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint(), "step {i} {act:?}");
        let bytes = |w: &World| w.net.iter().map(|m| m.frags.clone()).collect::<Vec<_>>();
        assert_eq!(bytes(&a), bytes(&b), "step {i} {act:?}");
    }
}

/// The checker must be able to fail: a ladder whose zero rung comes 10 s into a stall.
#[test]
fn pqk1_model_detects_seeded_bug() {
    let mut search = Search::default();
    let err = explore(
        1,
        4,
        |w| {
            for rt in &mut w.rt {
                rt.fault.ladder_zero_s = Some(10);
                rt.fault.ladder_max_zero_s = Some(10);
            }
        },
        &mut search,
    )
    .expect_err("seeded bug not detected");
    assert!(err.contains("S6"), "{err}");
}
