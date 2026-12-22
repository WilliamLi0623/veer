// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frozen L2 carrier map ABI v1 (`F4`, frozen in v0.6.0; active in v0.7.0).
//!
//! Mirrors `ebpf/include/te_l2_abi_v1.h` byte-for-byte with compile-time size,
//! alignment, and field-offset assertions for Route C (`ebpf/te_l2_pw.bpf.c`).

use core::mem::{align_of, offset_of, size_of};

pub const TE_L2_ABI_VERSION: u32 = 1;
pub const TE_L2_MAP_MAX_ENTRIES: u32 = 2048;

pub const TE_L2_FLAG_VLAN_STRIP: u16 = 1 << 0;
pub const TE_L2_FLAG_COUNTERS: u16 = 1 << 1;
pub const TE_L2_FLAG_FLEX_CARRIER: u16 = 1 << 2;
pub const TE_L2_FLAG_DROP: u16 = 1 << 3;
pub const TE_L2_FLAG_REDIRECT_EGRESS: u16 = 1 << 4;

/// Required destination MAC on `sr0` so `bpf_redirect(sr0, BPF_F_INGRESS)` passes `eth_type_trans()`
/// as `PACKET_HOST` rather than dropping as `PACKET_OTHERHOST` (Gate W3 P1-1).
pub const TE_L2_OUTER_DST_MAC: [u8; 6] = [0x02, 0x56, 0x45, 0x45, 0x52, 0x01];
pub const TE_L2_OUTER_DST_MAC_STR: &str = "02:56:45:45:52:01";

/// Encapsulation outer header length (`Eth 14 + IPv6 40 [+ reduced SRH 8 + 16*(n-1)]`).
#[inline]
pub const fn l2_encap_hdr_len(n_segs: u8) -> Option<u16> {
    match n_segs {
        1 => Some(54),
        2 => Some(78),
        3 => Some(94),
        _ => None,
    }
}

/// Lookup key (`struct te_l2_pw_key_v1`, 8 B).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TeL2PwKeyV1 {
    pub ifindex: u32,
    pub vlan: u16,
    pub pad: u16,
}

/// Carrier entry (`struct te_l2_pw_v1`, 80 B).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TeL2PwV1 {
    pub abi_version: u32,
    pub flags: u16,
    pub n_segs: u8,
    pub color: u8,
    pub hdr_len: u16,
    pub max_frame: u16,
    pub oif_ifindex: u32,
    pub src6: [u8; 16],
    pub segs: [[u8; 16]; 3],
}

const _: () = assert!(size_of::<TeL2PwKeyV1>() == 8);
const _: () = assert!(align_of::<TeL2PwKeyV1>() == 4);
const _: () = assert!(offset_of!(TeL2PwKeyV1, ifindex) == 0);
const _: () = assert!(offset_of!(TeL2PwKeyV1, vlan) == 4);
const _: () = assert!(offset_of!(TeL2PwKeyV1, pad) == 6);

const _: () = assert!(size_of::<TeL2PwV1>() == 80);
const _: () = assert!(align_of::<TeL2PwV1>() == 4);
const _: () = assert!(offset_of!(TeL2PwV1, abi_version) == 0);
const _: () = assert!(offset_of!(TeL2PwV1, flags) == 4);
const _: () = assert!(offset_of!(TeL2PwV1, n_segs) == 6);
const _: () = assert!(offset_of!(TeL2PwV1, color) == 7);
const _: () = assert!(offset_of!(TeL2PwV1, hdr_len) == 8);
const _: () = assert!(offset_of!(TeL2PwV1, max_frame) == 10);
const _: () = assert!(offset_of!(TeL2PwV1, oif_ifindex) == 12);
const _: () = assert!(offset_of!(TeL2PwV1, src6) == 16);
const _: () = assert!(offset_of!(TeL2PwV1, segs) == 32);

/// Per-CPU L2 pseudowire TCX counters (`struct te_l2_pw_stats_v1`, 32 B).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct TeL2PwStatsV1 {
    pub passed: u64,
    pub dropped_max_frame: u64,
    pub encap_err: u64,
    pub gso_pkts: u64,
}

const _: () = assert!(size_of::<TeL2PwStatsV1>() == 32);
const _: () = assert!(align_of::<TeL2PwStatsV1>() == 8);
const _: () = assert!(offset_of!(TeL2PwStatsV1, passed) == 0);
const _: () = assert!(offset_of!(TeL2PwStatsV1, dropped_max_frame) == 8);
const _: () = assert!(offset_of!(TeL2PwStatsV1, encap_err) == 16);
const _: () = assert!(offset_of!(TeL2PwStatsV1, gso_pkts) == 24);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2_pw_stats_layout() {
        assert_eq!(size_of::<TeL2PwStatsV1>(), 32);
        assert_eq!(align_of::<TeL2PwStatsV1>(), 8);
        assert_eq!(offset_of!(TeL2PwStatsV1, passed), 0);
        assert_eq!(offset_of!(TeL2PwStatsV1, dropped_max_frame), 8);
        assert_eq!(offset_of!(TeL2PwStatsV1, encap_err), 16);
        assert_eq!(offset_of!(TeL2PwStatsV1, gso_pkts), 24);
        assert_eq!(TE_L2_FLAG_DROP, 1 << 3);
        assert_eq!(TE_L2_FLAG_REDIRECT_EGRESS, 1 << 4);
    }

    #[test]
    fn l2_abi_v1_layout_and_hdr_lengths() {
        assert_eq!(size_of::<TeL2PwKeyV1>(), 8);
        assert_eq!(size_of::<TeL2PwV1>(), 80);
        assert_eq!(l2_encap_hdr_len(0), None);
        assert_eq!(l2_encap_hdr_len(1), Some(54));
        assert_eq!(l2_encap_hdr_len(2), Some(78));
        assert_eq!(l2_encap_hdr_len(3), Some(94));
        assert_eq!(l2_encap_hdr_len(4), None);

        let v = TeL2PwV1 {
            abi_version: TE_L2_ABI_VERSION,
            flags: TE_L2_FLAG_VLAN_STRIP | TE_L2_FLAG_COUNTERS,
            n_segs: 2,
            color: 10,
            hdr_len: 78,
            max_frame: 1356,
            oif_ifindex: 7,
            src6: [0xfd, 0x7e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            segs: [[0u8; 16]; 3],
        };
        assert_eq!(v.abi_version, 1);
        assert_eq!(v.hdr_len, 78);
    }
}
