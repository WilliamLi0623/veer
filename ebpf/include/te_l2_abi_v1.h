/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Frozen L2 pseudowire carrier map ABI v1 (F4, frozen in v0.6.0; active in v0.7.0).
 *
 * Route C (`ebpf/te_l2_pw.bpf.c`, MIT license) binds directly to this exact layout.
 * `BPF_F_INGRESS` redirect onto `sr0` runs `eth_type_trans()`, so `sr0` must carry
 * `TE_L2_OUTER_DST_MAC` (`02:56:45:45:52:01`, enforced by `attach-l2pw.sh` and `doctor`).
 *
 * Map spec (v0.7.0):
 *   BPF_MAP_TYPE_HASH, max_entries = TE_L2_MAP_MAX_ENTRIES (2048, aligned to the
 *   1,792 End.DX2 function slots in 0xF800..=0xFEFF), preallocated (~152 B/entry
 *   including kernel hash bucket overhead, ~304 KiB = 311,296 B total).
 *
 * Field conventions:
 *   - All multi-byte integers (`ifindex`, `vlan`, `abi_version`, `flags`,
 *     `hdr_len`, `max_frame`, `oif_ifindex`) use host byte order.
 *   - `vlan` holds the 12-bit 802.1Q VLAN ID (`1..=4094`, or `0` for port mode),
 *     never the full 16-bit TCI.
 *   - `segs[0..n_segs-1]` are stored in forward forwarding order (`segs[0]` = DA
 *     container); the eBPF encapsulator writes `segs[1..]` into the reduced SRH in
 *     RFC 8754 reversed order.
 *   - `max_frame` caps the customer Ethernet frame length after optional VLAN strip
 *     (the exact L2 payload length encapsulated into outer SRv6).
 */
#ifndef VEER_TE_L2_ABI_V1_H
#define VEER_TE_L2_ABI_V1_H

#include <linux/types.h>
#include <stddef.h>

#define TE_L2_ABI_VERSION      1u
#define TE_L2_MAP_MAX_ENTRIES  2048u

#define TE_L2_FLAG_VLAN_STRIP      (1u << 0)
#define TE_L2_FLAG_COUNTERS        (1u << 1)
#define TE_L2_FLAG_FLEX_CARRIER    (1u << 2)
#define TE_L2_FLAG_DROP            (1u << 3) /* Configured PW down -> TC_ACT_SHOT */
#define TE_L2_FLAG_REDIRECT_EGRESS (1u << 4) /* Redirect flags=0 (egress) instead of BPF_F_INGRESS */

/* Required L2 destination MAC on `sr0` so `bpf_redirect(sr0, BPF_F_INGRESS)` passes `eth_type_trans()`. */
#define TE_L2_OUTER_DST_MAC_0 0x02u
#define TE_L2_OUTER_DST_MAC_1 0x56u
#define TE_L2_OUTER_DST_MAC_2 0x45u
#define TE_L2_OUTER_DST_MAC_3 0x45u
#define TE_L2_OUTER_DST_MAC_4 0x52u
#define TE_L2_OUTER_DST_MAC_5 0x01u

/* Lookup key: customer AC interface index + optional 802.1Q VLAN ID (0 = port mode). */
struct te_l2_pw_key_v1 {
    __u32 ifindex;
    __u16 vlan;
    __u16 pad;
}; /* 8 B */

/* Carrier value: constant-length TCX encap parameters (54 / 78 / 94 B). */
struct te_l2_pw_v1 {
    __u32 abi_version;  /* must equal TE_L2_ABI_VERSION (1) */
    __u16 flags;        /* TE_L2_FLAG_* bitmask */
    __u8  n_segs;       /* 1..=3 containers */
    __u8  color;        /* TE Color (10, 20, 30, or Flex algo ID) */
    __u16 hdr_len;      /* 54 | 78 | 94 = Eth(14) + IPv6(40) [+ SRH(8 + 16*(n-1))] */
    __u16 max_frame;    /* min_verified_mtu - S, enforced in-program (TC_ACT_SHOT) */
    __u32 oif_ifindex;  /* redirect target ifindex (sr0) */
    __u8  src6[16];     /* outer IPv6 source address (tunsrc) */
    __u8  segs[3][16];  /* segs[0] = DA container; segs[1..n-1] = reduced SRH containers */
}; /* 80 B */

_Static_assert(sizeof(struct te_l2_pw_key_v1) == 8, "te_l2_pw_key_v1 must be 8 B");
_Static_assert(offsetof(struct te_l2_pw_key_v1, ifindex) == 0, "key.ifindex offset");
_Static_assert(offsetof(struct te_l2_pw_key_v1, vlan) == 4, "key.vlan offset");
_Static_assert(offsetof(struct te_l2_pw_key_v1, pad) == 6, "key.pad offset");

_Static_assert(sizeof(struct te_l2_pw_v1) == 80, "te_l2_pw_v1 must be 80 B");
_Static_assert(offsetof(struct te_l2_pw_v1, abi_version) == 0, "val.abi_version offset");
_Static_assert(offsetof(struct te_l2_pw_v1, flags) == 4, "val.flags offset");
_Static_assert(offsetof(struct te_l2_pw_v1, n_segs) == 6, "val.n_segs offset");
_Static_assert(offsetof(struct te_l2_pw_v1, color) == 7, "val.color offset");
_Static_assert(offsetof(struct te_l2_pw_v1, hdr_len) == 8, "val.hdr_len offset");
_Static_assert(offsetof(struct te_l2_pw_v1, max_frame) == 10, "val.max_frame offset");
_Static_assert(offsetof(struct te_l2_pw_v1, oif_ifindex) == 12, "val.oif_ifindex offset");
_Static_assert(offsetof(struct te_l2_pw_v1, src6) == 16, "val.src6 offset");
_Static_assert(offsetof(struct te_l2_pw_v1, segs) == 32, "val.segs offset");

/* Per-CPU L2 pseudowire TCX counters (`te_l2_pw_stats`, BPF_MAP_TYPE_PERCPU_ARRAY[1], 32 B). */
struct te_l2_pw_stats_v1 {
    __u64 passed;
    __u64 dropped_max_frame;
    __u64 encap_err;
    __u64 gso_pkts;
}; /* 32 B */

_Static_assert(sizeof(struct te_l2_pw_stats_v1) == 32, "te_l2_pw_stats_v1 must be 32 B");
_Static_assert(offsetof(struct te_l2_pw_stats_v1, passed) == 0, "stats.passed offset");
_Static_assert(offsetof(struct te_l2_pw_stats_v1, dropped_max_frame) == 8, "stats.dropped_max_frame offset");
_Static_assert(offsetof(struct te_l2_pw_stats_v1, encap_err) == 16, "stats.encap_err offset");
_Static_assert(offsetof(struct te_l2_pw_stats_v1, gso_pkts) == 24, "stats.gso_pkts offset");

#endif /* VEER_TE_L2_ABI_V1_H */
