use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use tokio::net::UdpSocket;
use veer_common::{encode_mtu_probe, AdjConfig, MtuProbePacket, NodeId};

/// Per-adjacency DF MTU self-check state with strict ACK matching and binary search
/// (fixes Mythos Stage 1 M3).
#[derive(Debug, Clone)]
pub struct MtuState {
    pub configured_mtu: u16,
    pub effective_mtu: u16,
    pub verified: bool,
    pub low_mtu: u16,
    pub high_mtu: u16,
    pub in_flight_seq: u32,
    pub in_flight_size: u16,
    pub pending_ack: bool,
    pub consecutive_misses: u8,
}

impl MtuState {
    pub fn new(configured_mtu: u16) -> Self {
        let cfg = configured_mtu.clamp(1280, 9000);
        Self {
            configured_mtu: cfg,
            effective_mtu: 1280, // conservative until explicitly DF-verified
            verified: false,
            low_mtu: 1280,
            high_mtu: cfg,
            in_flight_seq: 0,
            in_flight_size: 0,
            pending_ack: false,
            consecutive_misses: 0,
        }
    }

    pub fn next_probe_l3_mtu(&self) -> u16 {
        if !self.verified {
            // Fast check of configured MTU first; binary-search down on failure.
            if self.high_mtu == self.configured_mtu && self.consecutive_misses == 0 {
                return self.configured_mtu;
            }
            return (self.low_mtu + self.high_mtu).div_ceil(2);
        }
        // Once verified, re-probe current effective MTU periodically; if below configured, probe higher.
        if self.effective_mtu < self.configured_mtu {
            return (self.effective_mtu + self.configured_mtu).div_ceil(2);
        }
        self.configured_mtu
    }

    /// Strict in-flight ACK matching: must match `seq`, `probe_size`, and `my_boot_epoch`.
    pub fn on_ack(
        &mut self,
        my_boot_epoch: u64,
        echo_epoch: u64,
        seq: u32,
        probe_size: u16,
    ) -> bool {
        if !self.pending_ack
            || echo_epoch != my_boot_epoch
            || seq != self.in_flight_seq
            || probe_size != self.in_flight_size
        {
            return false;
        }
        let l3_mtu = probe_size.saturating_add(28).min(self.configured_mtu);
        self.verified = true;
        self.pending_ack = false;
        self.consecutive_misses = 0;
        if l3_mtu > self.effective_mtu || self.high_mtu == l3_mtu {
            self.effective_mtu = l3_mtu;
        }
        self.low_mtu = l3_mtu;
        if self.high_mtu < self.low_mtu {
            self.high_mtu = self.configured_mtu;
        }
        true
    }

    /// Number of consecutive missed steady-state MTU probes required before invalidating an
    /// already-verified MTU (prevents a single lost probe or transient outage from cascading to 1280).
    pub const STEADY_STATE_MISS_THRESHOLD: u8 = 3;

    pub fn on_miss(&mut self) {
        if !self.pending_ack {
            return;
        }
        let failed_l3 = self.in_flight_size.saturating_add(28);
        self.pending_ack = false;
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        // When already verified and re-probing at or below the verified floor, tolerate random
        // single/double probe loss before shrinking high_mtu and resetting verified.
        if self.verified
            && failed_l3 <= self.low_mtu
            && self.consecutive_misses < Self::STEADY_STATE_MISS_THRESHOLD
        {
            return;
        }
        if failed_l3 > 1280 {
            self.high_mtu = failed_l3.saturating_sub(1).max(1280);
        }
        if self.low_mtu > self.high_mtu {
            self.low_mtu = 1280;
            self.effective_mtu = 1280;
            self.verified = false;
        }
    }

    /// Resets the binary-search upper bound and pending miss counter when a transport recovers
    /// from `link_down`, preventing outage-time timeouts from pinning the post-recovery probe at
    /// 1280 B and cascading logical edge MTU downward.
    pub fn reset_search_on_recovery(&mut self) {
        self.high_mtu = self.configured_mtu;
        self.pending_ack = false;
        self.consecutive_misses = 0;
    }

    /// Handles a synchronous local `EMSGSIZE` from `send_to` during a DF MTU probe.
    ///
    /// Invalidates any previously verified MTU that now exceeds `failed_l3 - 1` so runtime
    /// interface MTU reductions (for example, lowering a WireGuard interface MTU when moving
    /// from IPv4 to IPv6 outer transport) drop `effective_mtu` immediately instead of staying
    /// stuck at a stale value until daemon restart.
    ///
    /// Returns `Some(next_candidate)` to continue binary-searching within the same round, or
    /// `None` if even the minimum IPv6 MTU (1280 B) failed locally.
    pub fn on_local_emsgsize(&mut self, failed_l3: u16) -> Option<u16> {
        self.pending_ack = false;
        if failed_l3 <= 1280 {
            self.high_mtu = 1280;
            self.low_mtu = 1280;
            self.effective_mtu = 1280;
            self.verified = false;
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            return None;
        }
        self.high_mtu = failed_l3.saturating_sub(1).max(1280);
        if self.low_mtu > self.high_mtu || self.effective_mtu > self.high_mtu {
            self.low_mtu = 1280;
            self.effective_mtu = 1280;
            self.verified = false;
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        }
        let next = (self.low_mtu + self.high_mtu).div_ceil(2);
        debug_assert!(next < failed_l3);
        Some(next)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_mtu_probe_for_transport(
    sock: &UdpSocket,
    my_id: NodeId,
    peer_id: NodeId,
    remote_addr: std::net::Ipv4Addr,
    remote_port: u16,
    boot_epoch: u64,
    psk: &[u8; 32],
    st: &mut MtuState,
    seq_counter: &mut u32,
) {
    let _ = run_mtu_probe_for_transport_counted(
        sock,
        my_id,
        peer_id,
        remote_addr,
        remote_port,
        boot_epoch,
        psk,
        st,
        seq_counter,
    )
    .await;
}

/// Runs one MTU probe round and returns `Some(udp_payload_bytes)` when a datagram
/// was actually transmitted on `sock` (local `EMSGSIZE` steps emit no packet).
#[allow(clippy::too_many_arguments)]
pub async fn run_mtu_probe_for_transport_counted(
    sock: &UdpSocket,
    my_id: NodeId,
    peer_id: NodeId,
    remote_addr: std::net::Ipv4Addr,
    remote_port: u16,
    boot_epoch: u64,
    psk: &[u8; 32],
    st: &mut MtuState,
    seq_counter: &mut u32,
) -> Option<usize> {
    run_mtu_probe_for_transport_counted_with(
        sock,
        my_id,
        peer_id,
        remote_addr,
        remote_port,
        boot_epoch,
        psk,
        st,
        seq_counter,
        |w| w,
    )
    .await
}

/// Runs one MTU probe round using `wrap_wire` to optionally encapsulate the v2 frame in `veer/v3`
/// while preserving the exact DF-tested UDP payload length (`candidate - 28`).
#[allow(clippy::too_many_arguments)]
pub async fn run_mtu_probe_for_transport_counted_with<F>(
    sock: &UdpSocket,
    my_id: NodeId,
    peer_id: NodeId,
    remote_addr: std::net::Ipv4Addr,
    remote_port: u16,
    boot_epoch: u64,
    psk: &[u8; 32],
    st: &mut MtuState,
    seq_counter: &mut u32,
    mut wrap_wire: F,
) -> Option<usize>
where
    F: FnMut(Vec<u8>) -> Vec<u8>,
{
    st.on_miss();
    let target = SocketAddrV4::new(remote_addr, remote_port);
    let mut candidate = st.next_probe_l3_mtu();

    // Up to 24 local EMSGSIZE binary-search steps within a single round (pure local errors,
    // zero packets on the wire) so even a 9000 -> 1280 runtime drop with mid-range reset
    // finds a sendable candidate immediately.
    for _ in 0..24 {
        let payload_len = candidate.saturating_sub(28).max(64);
        *seq_counter = seq_counter.wrapping_add(1).max(1);
        let pkt = MtuProbePacket {
            is_ack: false,
            src: my_id,
            dst: peer_id,
            boot_epoch,
            seq: *seq_counter,
            probe_size: payload_len,
            echo_epoch: 0,
        };
        let wire = wrap_wire(encode_mtu_probe(&pkt, psk).ok()?);
        match sock.send_to(&wire, target).await {
            Ok(sent) => {
                st.in_flight_seq = *seq_counter;
                st.in_flight_size = payload_len;
                st.pending_ack = true;
                return Some(sent);
            }
            Err(e) if e.raw_os_error() == Some(err_msgsize()) => {
                candidate = st.on_local_emsgsize(candidate)?;
            }
            Err(_) => return None,
        }
    }
    None
}

pub async fn run_mtu_probe_for_adj(
    sock: &UdpSocket,
    my_id: NodeId,
    boot_epoch: u64,
    psk: &[u8; 32],
    adj: &AdjConfig,
    st: &mut MtuState,
    seq_counter: &mut u32,
) {
    run_mtu_probe_for_transport(
        sock,
        my_id,
        adj.peer_id,
        adj.remote_addr,
        adj.remote_port,
        boot_epoch,
        psk,
        st,
        seq_counter,
    )
    .await;
}

pub fn _unused_map(_: &BTreeMap<NodeId, MtuState>) {}

#[cfg(unix)]
const fn err_msgsize() -> i32 {
    libc::EMSGSIZE
}

#[cfg(not(unix))]
const fn err_msgsize() -> i32 {
    10040 // WSAEMSGSIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_ack_requires_exact_inflight_match_and_binary_searches() {
        let mut st = MtuState::new(8976);
        assert!(!st.verified);
        assert_eq!(st.effective_mtu, 1280);
        st.in_flight_seq = 10;
        st.in_flight_size = 8948;
        st.pending_ack = true;

        // Wrong epoch / seq / size rejected
        assert!(!st.on_ack(999, 888, 10, 8948));
        assert!(!st.on_ack(999, 999, 9, 8948));
        assert!(!st.on_ack(999, 999, 10, 1392));
        assert!(!st.verified);

        // Miss narrows upper bound and triggers binary search
        st.on_miss();
        assert_eq!(st.high_mtu, 8975);
        assert!(st.next_probe_l3_mtu() < 8976 && st.next_probe_l3_mtu() > 1280);

        // Matching ACK verifies exact size
        st.in_flight_seq = 11;
        st.in_flight_size = 1392;
        st.pending_ack = true;
        assert!(st.on_ack(999, 999, 11, 1392));
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1420);
    }

    /// Simulates one `run_mtu_probe_for_adj` round + peer ACK against a local `iface_mtu` cap.
    fn simulate_round(st: &mut MtuState, iface_mtu: u16, seq: &mut u32) -> Option<u16> {
        st.on_miss();
        let mut candidate = st.next_probe_l3_mtu();
        for _ in 0..24 {
            *seq += 1;
            if candidate > iface_mtu {
                candidate = st.on_local_emsgsize(candidate)?;
                continue;
            }
            let payload_len = candidate.saturating_sub(28).max(64);
            st.in_flight_seq = *seq;
            st.in_flight_size = payload_len;
            st.pending_ack = true;
            assert!(st.on_ack(42, 42, *seq, payload_len));
            return Some(candidate);
        }
        panic!("MTU local EMSGSIZE binary search failed to converge within 24 steps");
    }

    #[test]
    fn runtime_emsgsize_invalidates_stale_verified_mtu_and_reconverges() {
        let mut st = MtuState::new(1440);
        let mut seq = 0u32;

        // Initial verification at 1440 succeeds.
        assert_eq!(simulate_round(&mut st, 1440, &mut seq), Some(1440));
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1440);

        // Runtime interface MTU drops from 1440 to 1420 (e.g., migrating WG underlay v4 -> v6).
        // First EMSGSIZE on 1440 must immediately invalidate the stale verified 1440 state.
        let next = st.on_local_emsgsize(1440).expect("should keep searching");
        assert!(
            !st.verified,
            "stale verified flag must clear on EMSGSIZE <= low_mtu"
        );
        assert_eq!(st.effective_mtu, 1280);
        assert_eq!(st.low_mtu, 1280);
        assert_eq!(st.high_mtu, 1439);
        assert!((1280..1440).contains(&next));

        // Complete reconvergence rounds under the new 1420 interface MTU.
        for _ in 0..8 {
            let sent = simulate_round(&mut st, 1420, &mut seq).expect("should send probe");
            assert!(sent <= 1420);
        }
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1420);

        // Subsequent steady-state rounds probe above 1420, hit EMSGSIZE, and settle on 1420
        // without dropping `verified` or `effective_mtu`.
        let sent = simulate_round(&mut st, 1420, &mut seq);
        assert_eq!(sent, Some(1420));
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1420);

        // Mid-range drop (1420 -> 1400) while effective_mtu < configured_mtu also reconverges.
        for _ in 0..8 {
            let sent = simulate_round(&mut st, 1400, &mut seq).expect("should send probe");
            assert!(sent <= 1400);
        }
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1400);

        // Raising interface MTU back to 1440 reconverges upward cleanly.
        for _ in 0..8 {
            simulate_round(&mut st, 1440, &mut seq).expect("should send probe");
        }
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1440);
    }

    #[test]
    fn runtime_emsgsize_handles_jumbo_drop_and_1280_floor() {
        let mut st = MtuState::new(8976);
        let mut seq = 0u32;
        assert_eq!(simulate_round(&mut st, 8976, &mut seq), Some(8976));
        assert_eq!(st.effective_mtu, 8976);

        // Sudden jumbo -> 1420 drop finds a sendable packet in a single round.
        let sent = simulate_round(&mut st, 1420, &mut seq).expect("single-round fallback");
        assert!((1280..=1420).contains(&sent));
        for _ in 0..14 {
            simulate_round(&mut st, 1420, &mut seq).expect("reconverge to 1420");
        }
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1420);

        // Interface broken below 1280: EMSGSIZE at 1280 clears verified and stops cleanly.
        assert_eq!(simulate_round(&mut st, 1200, &mut seq), None);
        assert!(!st.verified);
        assert_eq!(st.effective_mtu, 1280);
        assert_eq!(st.low_mtu, 1280);
        assert_eq!(st.high_mtu, 1280);
    }

    #[test]
    fn steady_state_mtu_tolerates_two_misses_before_reset() {
        let mut st = MtuState::new(1420);
        let mut seq = 0u32;
        assert_eq!(simulate_round(&mut st, 1420, &mut seq), Some(1420));
        assert!(st.verified);
        assert_eq!(st.effective_mtu, 1420);

        // Two missed steady-state probes at 1420 must NOT drop verified/effective_mtu.
        for _ in 0..2 {
            st.in_flight_seq += 1;
            st.in_flight_size = 1392;
            st.pending_ack = true;
            st.on_miss();
            assert!(st.verified);
            assert_eq!(st.effective_mtu, 1420);
        }

        // Third consecutive miss invalidates verified and resumes binary search.
        st.in_flight_seq += 1;
        st.in_flight_size = 1392;
        st.pending_ack = true;
        st.on_miss();
        assert!(!st.verified);
        assert_eq!(st.effective_mtu, 1280);

        // Recovery resets search window back to configured_mtu so next probe checks full MTU first.
        st.reset_search_on_recovery();
        assert_eq!(st.high_mtu, 1420);
        assert_eq!(st.consecutive_misses, 0);
        assert_eq!(st.next_probe_l3_mtu(), 1420);
    }
}
