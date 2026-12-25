// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exact control-plane inner-L3 and WireGuard outer-wire packet size formulas.
//!
//! Shared between daemon tests, `veerctl estimate`, and scale benchmark calibration
//! so analytic predictions and actual wire encoding remain bit-exact.

use crate::regime_a::{MAX_METRIC_ADJS, METRIC_ADJ_ENTRY_LEN};
use crate::wire::{
    AUTH_TAG_LEN, EDGE_ATTR_HEADER_LEN, EDGE_TRANSPORT_HEADER_LEN, EDGE_TRANSPORT_METRIC_LEN,
    ENDPOINT_OBSERVE_PACKET_LEN, FLEX_ALGO_PACKET_LEN, LSA_ENTRY_LEN, LSA_HEADER_LEN,
    MAX_EDGE_ATTR_ENTRIES, MAX_EDGE_TRANSPORT_ENTRIES, MAX_LSA_ENTRIES, PROBE_PACKET_LEN,
    PUNCH_COORD_PACKET_LEN,
};
use crate::wire_v3::{V3_HEADER_LEN, V3_MAC_LEN, V3_SIG_LEN};

/// Inner IPv4 (20 B) + UDP (8 B) header length for all control sockets (`netns_io.rs`).
pub const INNER_IPV4_UDP_OVERHEAD: usize = 28;
/// WireGuard data-packet overhead over an IPv4 underlay (20 IPv4 + 8 UDP + 32 WG).
pub const WG_OVERHEAD_IPV4: usize = 60;
/// WireGuard data-packet overhead over an IPv6 underlay (40 IPv6 + 8 UDP + 32 WG).
pub const WG_OVERHEAD_IPV6: usize = 80;
/// WireGuard Poly1305/ChaCha20 plaintext padding block size.
pub const WG_PAD_BLOCK: usize = 16;

/// MTU probe ACK UDP payload length (28 B header + 16 B BLAKE3 MAC, `wire.rs:402-404`).
pub const MTU_ACK_PAYLOAD_LEN: usize = 28 + AUTH_TAG_LEN;
/// S-BFD echo UDP payload length (`sbfd.rs:15`).
pub const SBFD_PAYLOAD_LEN: usize = 48;
/// Fixed `srv6-usid` `encap.red` overhead (40 B IPv6 outer header, no SRH).
pub const SRV6_USID_OVERHEAD: usize = 40;
/// Maximum DF-safe UDP payload for MsgType 9 (`transport_runtime.rs:23`).
pub const MAX_EDGE_TRANSPORT_WIRE_BYTES: usize = 1200;
/// Per-entry fixed header inside MsgType 9 (`peer_id: u16, active_tx_echo: u8, count: u8`).
pub const EDGE_TRANSPORT_ENTRY_FIXED_LEN: usize = 4;
/// Per-entry fixed header inside MsgType 8 (`EdgeAttr`: 16 B + 4 B per SRLG).
pub const EDGE_ATTR_ENTRY_FIXED_LEN: usize = 16;
/// Size of each SRLG ID in MsgType 8 (`u32`).
pub const EDGE_ATTR_SRLG_LEN: usize = 4;

/// Inner L3 packet size in bytes (`UDP payload + 20 B IPv4 + 8 B UDP`).
#[inline]
pub const fn inner_l3_bytes(udp_payload_len: usize) -> usize {
    udp_payload_len + INNER_IPV4_UDP_OVERHEAD
}

/// WireGuard outer L3 packet size in bytes:
/// `16 * ceil((udp_payload_len + 28) / 16) + underlay_overhead`.
#[inline]
pub const fn wg_wire_bytes(udp_payload_len: usize, underlay_overhead: usize) -> usize {
    let inner = inner_l3_bytes(udp_payload_len);
    let padded = inner.div_ceil(WG_PAD_BLOCK) * WG_PAD_BLOCK;
    padded + underlay_overhead
}

/// Outer L3 size of a standard 72 B Probe packet over WireGuard.
#[inline]
pub const fn probe_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(PROBE_PACKET_LEN, underlay_overhead)
}

/// Outer L3 size of an MTU probe at target inner L3 size `l3_mtu` (minimum 72 B inner L3).
#[inline]
pub const fn mtu_probe_wire_bytes(l3_mtu: usize, underlay_overhead: usize) -> usize {
    let payload = if l3_mtu > INNER_IPV4_UDP_OVERHEAD {
        let p = l3_mtu - INNER_IPV4_UDP_OVERHEAD;
        if p < MTU_ACK_PAYLOAD_LEN {
            MTU_ACK_PAYLOAD_LEN
        } else {
            p
        }
    } else {
        MTU_ACK_PAYLOAD_LEN
    };
    wg_wire_bytes(payload, underlay_overhead)
}

/// Outer L3 size of a 44 B MTU probe ACK packet over WireGuard.
#[inline]
pub const fn mtu_ack_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(MTU_ACK_PAYLOAD_LEN, underlay_overhead)
}

/// Outer L3 size of a single S-BFD packet traversing SRv6/SR-MPLS (`srv6_overhead`) inside WireGuard.
#[inline]
pub const fn sbfd_wire_bytes(srv6_overhead: usize, underlay_overhead: usize) -> usize {
    let inner = inner_l3_bytes(SBFD_PAYLOAD_LEN) + srv6_overhead;
    let padded = inner.div_ceil(WG_PAD_BLOCK) * WG_PAD_BLOCK;
    padded + underlay_overhead
}

/// Inner L3 size of an S-BFD packet including outer SRv6/SR-MPLS header (before WireGuard).
#[inline]
pub const fn sbfd_inner_bytes(srv6_overhead: usize) -> usize {
    inner_l3_bytes(SBFD_PAYLOAD_LEN) + srv6_overhead
}

/// Number of `EdgeLsa` fragments emitted for `degree` adjacencies.
#[inline]
pub const fn lsa_fragment_count(degree: usize) -> usize {
    if degree == 0 {
        0
    } else {
        degree.div_ceil(MAX_LSA_ENTRIES)
    }
}

/// UDP payload length of one `EdgeLsa` fragment holding `entries` entries.
#[inline]
pub const fn lsa_fragment_payload_bytes(entries: usize) -> usize {
    LSA_HEADER_LEN + entries * LSA_ENTRY_LEN + AUTH_TAG_LEN
}

/// Total outer L3 WireGuard bytes for one full `EdgeLsa` origination of `degree` adjacencies.
pub const fn lsa_origination_wire_bytes(degree: usize, underlay_overhead: usize) -> usize {
    if degree == 0 {
        return 0;
    }
    let frags = lsa_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_LSA_ENTRIES;
    full_frags
        * wg_wire_bytes(
            lsa_fragment_payload_bytes(MAX_LSA_ENTRIES),
            underlay_overhead,
        )
        + wg_wire_bytes(lsa_fragment_payload_bytes(rem), underlay_overhead)
}

/// Total inner L3 bytes (UDP payload + 28 B per fragment) for one `EdgeLsa` origination.
pub const fn lsa_origination_inner_bytes(degree: usize) -> usize {
    if degree == 0 {
        return 0;
    }
    let frags = lsa_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_LSA_ENTRIES;
    full_frags * inner_l3_bytes(lsa_fragment_payload_bytes(MAX_LSA_ENTRIES))
        + inner_l3_bytes(lsa_fragment_payload_bytes(rem))
}

/// Maximum entries that fit in one DF-safe `MsgType 9 (EdgeTransport)` packet when each
/// adjacency has `transports_per_adj` transports (`1..=4`).
pub const fn edge_transport_entries_per_packet(transports_per_adj: usize) -> usize {
    let t = if transports_per_adj == 0 {
        1
    } else {
        transports_per_adj
    };
    let entry_bytes = EDGE_TRANSPORT_ENTRY_FIXED_LEN + t * EDGE_TRANSPORT_METRIC_LEN;
    let budget = MAX_EDGE_TRANSPORT_WIRE_BYTES - EDGE_TRANSPORT_HEADER_LEN - AUTH_TAG_LEN;
    let by_size = budget / entry_bytes;
    let capped = if by_size == 0 { 1 } else { by_size };
    if capped > MAX_EDGE_TRANSPORT_ENTRIES {
        MAX_EDGE_TRANSPORT_ENTRIES
    } else {
        capped
    }
}

/// Number of `MsgType 9` packets emitted for `multi_adj_count` multi-transport adjacencies.
pub const fn edge_transport_packet_count(
    multi_adj_count: usize,
    transports_per_adj: usize,
) -> usize {
    if multi_adj_count == 0 {
        return 0;
    }
    let per_pkt = edge_transport_entries_per_packet(transports_per_adj);
    multi_adj_count.div_ceil(per_pkt)
}

/// Total outer L3 WireGuard bytes for one `MsgType 9 (EdgeTransport)` origination.
pub const fn edge_transport_origination_wire_bytes(
    multi_adj_count: usize,
    transports_per_adj: usize,
    underlay_overhead: usize,
) -> usize {
    if multi_adj_count == 0 {
        return 0;
    }
    let t = if transports_per_adj == 0 {
        1
    } else {
        transports_per_adj
    };
    let entry_bytes = EDGE_TRANSPORT_ENTRY_FIXED_LEN + t * EDGE_TRANSPORT_METRIC_LEN;
    let per_pkt = edge_transport_entries_per_packet(t);
    let pkts = multi_adj_count.div_ceil(per_pkt);
    let full_pkts = pkts - 1;
    let rem = multi_adj_count - full_pkts * per_pkt;
    let full_payload = EDGE_TRANSPORT_HEADER_LEN + per_pkt * entry_bytes + AUTH_TAG_LEN;
    let rem_payload = EDGE_TRANSPORT_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN;
    full_pkts * wg_wire_bytes(full_payload, underlay_overhead)
        + wg_wire_bytes(rem_payload, underlay_overhead)
}

/// Total inner L3 bytes for one `MsgType 9 (EdgeTransport)` origination.
pub const fn edge_transport_origination_inner_bytes(
    multi_adj_count: usize,
    transports_per_adj: usize,
) -> usize {
    if multi_adj_count == 0 {
        return 0;
    }
    let t = if transports_per_adj == 0 {
        1
    } else {
        transports_per_adj
    };
    let entry_bytes = EDGE_TRANSPORT_ENTRY_FIXED_LEN + t * EDGE_TRANSPORT_METRIC_LEN;
    let per_pkt = edge_transport_entries_per_packet(t);
    let pkts = multi_adj_count.div_ceil(per_pkt);
    let full_pkts = pkts - 1;
    let rem = multi_adj_count - full_pkts * per_pkt;
    let full_payload = EDGE_TRANSPORT_HEADER_LEN + per_pkt * entry_bytes + AUTH_TAG_LEN;
    let rem_payload = EDGE_TRANSPORT_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN;
    full_pkts * inner_l3_bytes(full_payload) + inner_l3_bytes(rem_payload)
}

/// Number of `MsgType 8 (EdgeAttr)` fragments emitted for `degree` adjacencies.
#[inline]
pub const fn edge_attr_fragment_count(degree: usize) -> usize {
    if degree == 0 {
        0
    } else {
        degree.div_ceil(MAX_EDGE_ATTR_ENTRIES)
    }
}

/// Total outer L3 WireGuard bytes for one `MsgType 8 (EdgeAttr)` origination.
pub const fn edge_attr_origination_wire_bytes(
    degree: usize,
    srlg_per_edge: usize,
    underlay_overhead: usize,
) -> usize {
    if degree == 0 {
        return 0;
    }
    let entry_bytes = EDGE_ATTR_ENTRY_FIXED_LEN + srlg_per_edge * EDGE_ATTR_SRLG_LEN;
    let frags = edge_attr_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_EDGE_ATTR_ENTRIES;
    let full_payload = EDGE_ATTR_HEADER_LEN + MAX_EDGE_ATTR_ENTRIES * entry_bytes + AUTH_TAG_LEN;
    let rem_payload = EDGE_ATTR_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN;
    full_frags * wg_wire_bytes(full_payload, underlay_overhead)
        + wg_wire_bytes(rem_payload, underlay_overhead)
}

/// Total inner L3 bytes for one `MsgType 8 (EdgeAttr)` origination.
pub const fn edge_attr_origination_inner_bytes(degree: usize, srlg_per_edge: usize) -> usize {
    if degree == 0 {
        return 0;
    }
    let entry_bytes = EDGE_ATTR_ENTRY_FIXED_LEN + srlg_per_edge * EDGE_ATTR_SRLG_LEN;
    let frags = edge_attr_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_EDGE_ATTR_ENTRIES;
    let full_payload = EDGE_ATTR_HEADER_LEN + MAX_EDGE_ATTR_ENTRIES * entry_bytes + AUTH_TAG_LEN;
    let rem_payload = EDGE_ATTR_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN;
    full_frags * inner_l3_bytes(full_payload) + inner_l3_bytes(rem_payload)
}

/// Outer L3 WireGuard bytes for one `MsgType 5 (FlexAlgo)` advertisement.
#[inline]
pub const fn flex_algo_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(FLEX_ALGO_PACKET_LEN, underlay_overhead)
}

/// Outer L3 WireGuard bytes for one `MsgType 6 (EndpointObserve)` frame.
#[inline]
pub const fn endpoint_observe_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(ENDPOINT_OBSERVE_PACKET_LEN, underlay_overhead)
}

/// `veer/v3` pair-MAC probe UDP payload length: `32 + (72 - 16) + 16 = 104 B` (`W5 #9`).
pub const V3_PROBE_PACKET_LEN: usize =
    V3_HEADER_LEN + (PROBE_PACKET_LEN - AUTH_TAG_LEN) + V3_MAC_LEN;
/// `veer/v3` pair-MAC MTU probe ACK UDP payload length: `32 + (44 - 16) + 16 = 76 B`.
pub const V3_MTU_ACK_PAYLOAD_LEN: usize =
    V3_HEADER_LEN + (MTU_ACK_PAYLOAD_LEN - AUTH_TAG_LEN) + V3_MAC_LEN;
/// Per-frame UDP payload delta when wrapping a `veer/v2` flooded frame into `veer/v3` Ed25519:
/// `32 (v3 hdr) + 64 (Ed25519 sig) - 16 (stripped v2 MAC) = +80 B` (`W5 #9`).
pub const V3_FLOOD_WRAP_DELTA_BYTES: usize = V3_HEADER_LEN + V3_SIG_LEN - AUTH_TAG_LEN;
/// `veer/v3` `MetricLsa` fixed per-fragment framing (`32 B v3 hdr + 2 B payload hdr + 64 B sig = 98 B`).
pub const V3_METRIC_LSA_FIXED_LEN: usize = V3_HEADER_LEN + 2 + V3_SIG_LEN;

/// Outer L3 WireGuard bytes for a `veer/v3` 104 B probe packet (`W5 #9`).
#[inline]
pub const fn v3_probe_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(V3_PROBE_PACKET_LEN, underlay_overhead)
}

/// Outer L3 WireGuard bytes for a `veer/v3` 76 B MTU ACK packet.
#[inline]
pub const fn v3_mtu_ack_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(V3_MTU_ACK_PAYLOAD_LEN, underlay_overhead)
}

/// Number of `veer/v3` `MetricLsa` fragments emitted for `degree` adjacencies.
#[inline]
pub const fn v3_metric_lsa_fragment_count(degree: usize) -> usize {
    if degree == 0 {
        0
    } else {
        degree.div_ceil(MAX_METRIC_ADJS)
    }
}

/// UDP payload length of one `veer/v3` `MetricLsa` fragment holding `entries` 59 B entries (`W5 #9`).
#[inline]
pub const fn v3_metric_lsa_fragment_payload_bytes(entries: usize) -> usize {
    V3_METRIC_LSA_FIXED_LEN + entries * METRIC_ADJ_ENTRY_LEN
}

/// Total inner L3 bytes for one `veer/v3` `MetricLsa` origination of `degree` adjacencies.
pub const fn v3_metric_lsa_origination_inner_bytes(degree: usize) -> usize {
    if degree == 0 {
        return 0;
    }
    let frags = v3_metric_lsa_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_METRIC_ADJS;
    full_frags * inner_l3_bytes(v3_metric_lsa_fragment_payload_bytes(MAX_METRIC_ADJS))
        + inner_l3_bytes(v3_metric_lsa_fragment_payload_bytes(rem))
}

/// Total outer L3 WireGuard bytes for one `veer/v3` `MetricLsa` origination of `degree` adjacencies.
pub const fn v3_metric_lsa_origination_wire_bytes(
    degree: usize,
    underlay_overhead: usize,
) -> usize {
    if degree == 0 {
        return 0;
    }
    let frags = v3_metric_lsa_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_METRIC_ADJS;
    full_frags
        * wg_wire_bytes(
            v3_metric_lsa_fragment_payload_bytes(MAX_METRIC_ADJS),
            underlay_overhead,
        )
        + wg_wire_bytes(v3_metric_lsa_fragment_payload_bytes(rem), underlay_overhead)
}

/// Total inner L3 bytes for one `veer/v3`-wrapped `EdgeTransport` origination (`+80 B` per frame).
pub const fn v3_edge_transport_origination_inner_bytes(
    multi_adj_count: usize,
    transports_per_adj: usize,
) -> usize {
    if multi_adj_count == 0 {
        return 0;
    }
    let pkts = edge_transport_packet_count(multi_adj_count, transports_per_adj);
    edge_transport_origination_inner_bytes(multi_adj_count, transports_per_adj)
        + pkts * V3_FLOOD_WRAP_DELTA_BYTES
}

/// Total outer L3 WireGuard bytes for one `veer/v3`-wrapped `EdgeTransport` origination (`+80 B`/frame).
pub const fn v3_edge_transport_origination_wire_bytes(
    multi_adj_count: usize,
    transports_per_adj: usize,
    underlay_overhead: usize,
) -> usize {
    if multi_adj_count == 0 {
        return 0;
    }
    let t = if transports_per_adj == 0 {
        1
    } else {
        transports_per_adj
    };
    let entry_bytes = EDGE_TRANSPORT_ENTRY_FIXED_LEN + t * EDGE_TRANSPORT_METRIC_LEN;
    let per_pkt = edge_transport_entries_per_packet(t);
    let pkts = multi_adj_count.div_ceil(per_pkt);
    let full_pkts = pkts - 1;
    let rem = multi_adj_count - full_pkts * per_pkt;
    let full_payload = EDGE_TRANSPORT_HEADER_LEN
        + per_pkt * entry_bytes
        + AUTH_TAG_LEN
        + V3_FLOOD_WRAP_DELTA_BYTES;
    let rem_payload =
        EDGE_TRANSPORT_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN + V3_FLOOD_WRAP_DELTA_BYTES;
    full_pkts * wg_wire_bytes(full_payload, underlay_overhead)
        + wg_wire_bytes(rem_payload, underlay_overhead)
}

/// Total inner L3 bytes for one `veer/v3`-wrapped `EdgeAttr` origination (`+80 B` per fragment).
pub const fn v3_edge_attr_origination_inner_bytes(degree: usize, srlg_per_edge: usize) -> usize {
    if degree == 0 {
        return 0;
    }
    let frags = edge_attr_fragment_count(degree);
    edge_attr_origination_inner_bytes(degree, srlg_per_edge) + frags * V3_FLOOD_WRAP_DELTA_BYTES
}

/// Total outer L3 WireGuard bytes for one `veer/v3`-wrapped `EdgeAttr` origination (`+80 B`/fragment).
pub const fn v3_edge_attr_origination_wire_bytes(
    degree: usize,
    srlg_per_edge: usize,
    underlay_overhead: usize,
) -> usize {
    if degree == 0 {
        return 0;
    }
    let entry_bytes = EDGE_ATTR_ENTRY_FIXED_LEN + srlg_per_edge * EDGE_ATTR_SRLG_LEN;
    let frags = edge_attr_fragment_count(degree);
    let full_frags = frags - 1;
    let rem = degree - full_frags * MAX_EDGE_ATTR_ENTRIES;
    let full_payload = EDGE_ATTR_HEADER_LEN
        + MAX_EDGE_ATTR_ENTRIES * entry_bytes
        + AUTH_TAG_LEN
        + V3_FLOOD_WRAP_DELTA_BYTES;
    let rem_payload =
        EDGE_ATTR_HEADER_LEN + rem * entry_bytes + AUTH_TAG_LEN + V3_FLOOD_WRAP_DELTA_BYTES;
    full_frags * wg_wire_bytes(full_payload, underlay_overhead)
        + wg_wire_bytes(rem_payload, underlay_overhead)
}

/// Outer L3 WireGuard bytes for one `veer/v3`-wrapped `FlexAlgo` frame (`+80 B`).
#[inline]
pub const fn v3_flex_algo_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(
        FLEX_ALGO_PACKET_LEN + V3_FLOOD_WRAP_DELTA_BYTES,
        underlay_overhead,
    )
}

/// Outer L3 WireGuard bytes for one `MsgType 7 (PunchCoord)` frame.
#[inline]
pub const fn punch_coord_wire_bytes(underlay_overhead: usize) -> usize {
    wg_wire_bytes(PUNCH_COORD_PACKET_LEN, underlay_overhead)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_size_matches_report_table() {
        // Probe: 72 B payload + 28 = 100 -> pad 112 + 60/80 = 172 / 192.
        assert_eq!(probe_wire_bytes(WG_OVERHEAD_IPV4), 172);
        assert_eq!(probe_wire_bytes(WG_OVERHEAD_IPV6), 192);

        // MTU probe (1420 inner L3) & ACK (44 B payload).
        assert_eq!(mtu_probe_wire_bytes(1420, WG_OVERHEAD_IPV4), 1484);
        assert_eq!(mtu_probe_wire_bytes(1420, WG_OVERHEAD_IPV6), 1504);
        assert_eq!(mtu_ack_wire_bytes(WG_OVERHEAD_IPV4), 140);
        assert_eq!(mtu_ack_wire_bytes(WG_OVERHEAD_IPV6), 160);

        // S-BFD over srv6-usid encap.red (+40 B): 48+28+40 = 116 -> pad 128 + 60/80 = 188 / 208.
        assert_eq!(sbfd_wire_bytes(SRV6_USID_OVERHEAD, WG_OVERHEAD_IPV4), 188);
        assert_eq!(sbfd_wire_bytes(SRV6_USID_OVERHEAD, WG_OVERHEAD_IPV6), 208);

        // Full 16-entry LSA fragment: 24 + 960 + 16 = 1000 -> +28 = 1028 -> pad 1040 + 60/80 = 1100 / 1120.
        assert_eq!(lsa_fragment_payload_bytes(16), 1000);
        assert_eq!(wg_wire_bytes(1000, WG_OVERHEAD_IPV4), 1100);
        assert_eq!(wg_wire_bytes(1000, WG_OVERHEAD_IPV6), 1120);

        // S_lsa full-mesh reference values (degree = N - 1, IPv4 underlay).
        assert_eq!(lsa_origination_wire_bytes(3, WG_OVERHEAD_IPV4), 316); // N=4
        assert_eq!(lsa_origination_wire_bytes(9, WG_OVERHEAD_IPV4), 668); // N=10
        assert_eq!(lsa_origination_wire_bytes(19, WG_OVERHEAD_IPV4), 1416); // N=20
        assert_eq!(lsa_origination_wire_bytes(31, WG_OVERHEAD_IPV4), 2136); // N=32
        assert_eq!(lsa_origination_wire_bytes(49, WG_OVERHEAD_IPV4), 3488); // N=50
        assert_eq!(lsa_origination_wire_bytes(99, WG_OVERHEAD_IPV4), 6916); // N=100

        // MsgType 9 packing (T=2 -> 60 B/entry -> 16/pkt -> 1100/1120; T=4 -> 116 B/entry -> 10/pkt).
        assert_eq!(edge_transport_entries_per_packet(2), 16);
        assert_eq!(edge_transport_entries_per_packet(4), 10);
        assert_eq!(
            edge_transport_origination_wire_bytes(16, 2, WG_OVERHEAD_IPV4),
            1100
        );
        assert_eq!(
            edge_transport_origination_wire_bytes(16, 2, WG_OVERHEAD_IPV6),
            1120
        );

        // EdgeAttr (k=16, s=0 -> 24+256+16 = 296 -> +28 = 324 -> pad 336 + 60/80 = 396 / 416).
        assert_eq!(
            edge_attr_origination_wire_bytes(16, 0, WG_OVERHEAD_IPV4),
            396
        );
        assert_eq!(
            edge_attr_origination_wire_bytes(16, 0, WG_OVERHEAD_IPV6),
            416
        );

        // Fixed control frames.
        assert_eq!(flex_algo_wire_bytes(WG_OVERHEAD_IPV4), 156);
        assert_eq!(flex_algo_wire_bytes(WG_OVERHEAD_IPV6), 176);
        assert_eq!(endpoint_observe_wire_bytes(WG_OVERHEAD_IPV4), 188);
        assert_eq!(endpoint_observe_wire_bytes(WG_OVERHEAD_IPV6), 208);
        assert_eq!(punch_coord_wire_bytes(WG_OVERHEAD_IPV4), 188);
        assert_eq!(punch_coord_wire_bytes(WG_OVERHEAD_IPV6), 208);

        // W5 #9: veer/v3 probe (104 B payload), +80 B flooded wrap delta, 59 B MetricLsa entries.
        assert_eq!(V3_PROBE_PACKET_LEN, 104);
        assert_eq!(V3_FLOOD_WRAP_DELTA_BYTES, 80);
        assert_eq!(
            v3_probe_wire_bytes(WG_OVERHEAD_IPV4),
            wg_wire_bytes(104, WG_OVERHEAD_IPV4)
        );
        assert_eq!(v3_metric_lsa_fragment_payload_bytes(16), 98 + 16 * 59);
    }
}
