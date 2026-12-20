use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use te_common::{encode_mtu_probe, AdjConfig, MtuProbePacket, NodeId};
use tokio::net::UdpSocket;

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
    pub fn on_ack(&mut self, my_boot_epoch: u64, echo_epoch: u64, seq: u32, probe_size: u16) -> bool {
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

    pub fn on_miss(&mut self) {
        if !self.pending_ack {
            return;
        }
        let failed_l3 = self.in_flight_size.saturating_add(28);
        self.pending_ack = false;
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        if failed_l3 > 1280 {
            self.high_mtu = failed_l3.saturating_sub(1).max(1280);
        }
        if self.low_mtu > self.high_mtu {
            self.low_mtu = 1280;
            self.effective_mtu = 1280;
            self.verified = false;
        }
    }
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
    st.on_miss();
    let target = SocketAddrV4::new(adj.remote_addr, adj.remote_port);
    let mut candidate = st.next_probe_l3_mtu();

    // Up to 6 local EMSGSIZE binary-search steps within a single round
    for _ in 0..6 {
        let payload_len = candidate.saturating_sub(28).max(64);
        *seq_counter = seq_counter.wrapping_add(1).max(1);
        let pkt = MtuProbePacket {
            is_ack: false,
            src: my_id,
            dst: adj.peer_id,
            boot_epoch,
            seq: *seq_counter,
            probe_size: payload_len,
            echo_epoch: 0,
        };
        let Ok(wire) = encode_mtu_probe(&pkt, psk) else {
            return;
        };
        match sock.send_to(&wire, target).await {
            Ok(_) => {
                st.in_flight_seq = *seq_counter;
                st.in_flight_size = payload_len;
                st.pending_ack = true;
                return;
            }
            Err(e) if e.raw_os_error() == Some(err_msgsize()) => {
                st.high_mtu = candidate.saturating_sub(1).max(1280);
                if candidate <= 1280 {
                    return;
                }
                candidate = (st.low_mtu + st.high_mtu).div_ceil(2);
            }
            Err(_) => return,
        }
    }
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
}
