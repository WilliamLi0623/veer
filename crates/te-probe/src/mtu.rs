use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use te_common::{encode_mtu_probe, AdjConfig, MtuProbePacket, NodeId};
use tokio::net::UdpSocket;

/// Per-adjacency DF MTU self-check state (addresses Mythos Stage 0 M4).
/// Probes UDP payloads using IP_PMTUDISC_DO and steps down cleanly if oversized packets fail.
#[derive(Debug, Clone)]
pub struct MtuState {
    pub configured_mtu: u16,
    pub effective_mtu: u16,
    pub last_ack_seq: u32,
    pub in_flight_seq: u32,
    pub in_flight_size: u16,
    pub pending_ack: bool,
    pub consecutive_misses: u8,
}

impl MtuState {
    pub fn new(configured_mtu: u16) -> Self {
        Self {
            configured_mtu,
            effective_mtu: configured_mtu.min(1500), // conservative until DF probe confirms larger
            last_ack_seq: 0,
            in_flight_seq: 0,
            in_flight_size: 0,
            pending_ack: false,
            consecutive_misses: 0,
        }
    }

    pub fn on_ack(&mut self, seq: u32, probe_size: u16) {
        if seq >= self.last_ack_seq {
            self.last_ack_seq = seq;
            // IPv4 (20) + UDP (8) + payload
            let l3_mtu = probe_size.saturating_add(28).min(self.configured_mtu);
            self.effective_mtu = l3_mtu;
            self.pending_ack = false;
            self.consecutive_misses = 0;
        }
    }

    pub fn on_miss(&mut self) {
        if self.pending_ack {
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            if self.consecutive_misses >= 2 {
                // Step down to safe Ethernet / WG baseline until next successful DF confirmation.
                self.effective_mtu = self.effective_mtu.min(1420);
                self.pending_ack = false;
            }
        }
    }
}

pub async fn run_mtu_round(
    sock: &UdpSocket,
    my_id: NodeId,
    boot_epoch: u16,
    psk: &[u8; 32],
    adjs: &[AdjConfig],
    states: &mut BTreeMap<NodeId, MtuState>,
    seq_counter: &mut u32,
) {
    for adj in adjs {
        let st = states
            .entry(adj.peer_id)
            .or_insert_with(|| MtuState::new(adj.configured_mtu));
        st.on_miss();

        // Try configured MTU first; fall back to 1420 if kernel reports EMSGSIZE locally.
        let candidates = if adj.configured_mtu > 1420 {
            vec![adj.configured_mtu, 1420]
        } else {
            vec![adj.configured_mtu]
        };

        let target = SocketAddrV4::new(adj.remote_addr, adj.remote_port);
        for l3_mtu in candidates {
            let payload_len = l3_mtu.saturating_sub(28).max(64);
            *seq_counter = seq_counter.wrapping_add(1).max(1);
            let pkt = MtuProbePacket {
                is_ack: false,
                src: my_id,
                dst: adj.peer_id,
                boot_epoch,
                seq: *seq_counter,
                probe_size: payload_len,
            };
            let Ok(wire) = encode_mtu_probe(&pkt, psk) else {
                continue;
            };
            match sock.send_to(&wire, target).await {
                Ok(_) => {
                    st.in_flight_seq = *seq_counter;
                    st.in_flight_size = payload_len;
                    st.pending_ack = true;
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                    // Kernel rejected oversized DF probe; try next smaller candidate.
                    continue;
                }
                Err(_) => break,
            }
        }
    }
}
