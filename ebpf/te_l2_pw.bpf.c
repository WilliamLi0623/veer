// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room TCX ingress L2 pseudowire SRv6 encapsulator for veer (v0.7.0 Wave 3 PR 7).
//
// Binds directly to the frozen `ebpf/include/te_l2_abi_v1.h` ABI v1 layout (`te_l2_pw_map`,
// `te_l2_pw_stats`). Uses zero GPL-only helpers (`SEC("license") = "MIT"`).
//
// Encapsulation flow (validated in Stage 0 S0-1..S0-4 on Linux 6.12 LTS and 7.0):
//   1. Key = { skb->ifindex, 12-bit VLAN ID (0 = port mode) }; fallback to port-mode key
//      { skb->ifindex, 0 } when a tagged frame hits a port-mode AC; miss -> TC_ACT_OK.
//   2. Verify `abi_version == 1`; reject configured-down (`TE_L2_FLAG_DROP`) or zero oif.
//   3. Optional `bpf_skb_vlan_pop` when `TE_L2_FLAG_VLAN_STRIP` is set.
//   4. GSO-aware `max_frame` enforcement (widened for IPv6/VLAN inner headers) -> TC_ACT_SHOT.
//   5. Constant-length `bpf_skb_change_head` + `bpf_skb_store_bytes`:
//        - `hdr_len == 54` (`n_segs == 1`, single uSID / Flex 40 B carrier, IPPROTO_ETHERNET = 143)
//        - `hdr_len == 78` (`n_segs == 2`, reduced SRH + 1 segment, IPPROTO_ROUTING = 43)
//        - `hdr_len == 94` (`n_segs == 3`) is ABI-reserved and rejected in v0.7.0.
//   6. `bpf_redirect(oif_ifindex, BPF_F_INGRESS)` onto `sr0` (or flags=0 if `TE_L2_FLAG_REDIRECT_EGRESS`).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "include/te_l2_abi_v1.h"

#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING 43
#endif
#ifndef IPPROTO_ETHERNET
#define IPPROTO_ETHERNET 143
#endif
#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

struct vlan_eth_hdr {
    __u8   h_dest[6];
    __u8   h_source[6];
    __be16 h_vlan_proto;
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
} __attribute__((packed));

struct srh_hdr_1 {
    __u8   nexthdr;
    __u8   hdrlen;
    __u8   type;
    __u8   segments_left;
    __u8   first_segment;
    __u8   flags;
    __be16 tag;
    __u8   seg0[16];
} __attribute__((packed));

struct outer_54 {
    struct ethhdr  eth;
    struct ipv6hdr ip6;
} __attribute__((packed));

struct outer_54_vlan {
    struct ethhdr  eth;
    struct ipv6hdr ip6;
    __u8           inner_macs[12];
    __be16         vlan_proto;
    __be16         vlan_tci;
} __attribute__((packed));

struct outer_78 {
    struct ethhdr    eth;
    struct ipv6hdr   ip6;
    struct srh_hdr_1 srh;
} __attribute__((packed));

struct outer_78_vlan {
    struct ethhdr    eth;
    struct ipv6hdr   ip6;
    struct srh_hdr_1 srh;
    __u8             inner_macs[12];
    __be16           vlan_proto;
    __be16           vlan_tci;
} __attribute__((packed));

_Static_assert(sizeof(struct outer_54) == 54, "outer_54 must be 54 B");
_Static_assert(sizeof(struct outer_54_vlan) == 70, "outer_54_vlan must be 70 B");
_Static_assert(sizeof(struct outer_78) == 78, "outer_78 must be 78 B");
_Static_assert(sizeof(struct outer_78_vlan) == 94, "outer_78_vlan must be 94 B");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, TE_L2_MAP_MAX_ENTRIES);
    __type(key, struct te_l2_pw_key_v1);
    __type(value, struct te_l2_pw_v1);
} te_l2_pw_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct te_l2_pw_stats_v1);
} te_l2_pw_stats SEC(".maps");

static __always_inline void fill_outer_eth_ip6(
    struct ethhdr *eth,
    void *ip6_dst,
    const struct te_l2_pw_v1 *pw,
    __u16 payload_len,
    __u8 nexthdr
) {
    struct ipv6hdr ip6 = {};
    /* Local sr0 dummy/redirect target does not validate L2 MACs; set deterministic LAA MACs. */
    eth->h_dest[0] = 0x02;
    eth->h_dest[1] = 0x56;
    eth->h_dest[2] = 0x45;
    eth->h_dest[3] = 0x45;
    eth->h_dest[4] = 0x52;
    eth->h_dest[5] = 0x01;
    eth->h_source[0] = 0x02;
    eth->h_source[1] = 0x56;
    eth->h_source[2] = 0x45;
    eth->h_source[3] = 0x45;
    eth->h_source[4] = 0x52;
    eth->h_source[5] = 0x02;
    eth->h_proto = bpf_htons(ETH_P_IPV6);

    ip6.version = 6;
    ip6.payload_len = bpf_htons(payload_len);
    ip6.nexthdr = nexthdr;
    ip6.hop_limit = 64;
    __builtin_memcpy(&ip6.saddr, pw->src6, 16);
    __builtin_memcpy(&ip6.daddr, pw->segs[0], 16);
    __builtin_memcpy(ip6_dst, &ip6, sizeof(ip6));
}

static __always_inline __u16 extract_vlan_id(struct __sk_buff *skb) {
    if (skb->vlan_present) {
        return (__u16)(skb->vlan_tci & 0x0fffu);
    }
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct vlan_eth_hdr *vh = data;
    if ((void *)(vh + 1) <= data_end && vh->h_vlan_proto == bpf_htons(ETH_P_8021Q)) {
        return (__u16)(bpf_ntohs(vh->h_vlan_TCI) & 0x0fffu);
    }
    return 0;
}

static __always_inline __u32 estimate_gso_hdr_len(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return 86; /* Conservative IPv6+TCP+options upper bound */
    }
    __be16 proto = eth->h_proto;
    __u32 vlan_extra = skb->vlan_present ? 4u : 0u;
    if (proto == bpf_htons(ETH_P_8021Q)) {
        struct vlan_eth_hdr *vh = data;
        if ((void *)(vh + 1) <= data_end) {
            proto = vh->h_vlan_encapsulated_proto;
            vlan_extra = 4u;
        }
    }
    if (proto == bpf_htons(ETH_P_IPV6)) {
        return 86u + vlan_extra; /* Eth(14) + IPv6(40) + TCP(32) [+ VLAN(4)] */
    }
    return 66u + vlan_extra; /* Eth(14) + IPv4(20) + TCP(32) [+ VLAN(4)] */
}

SEC("tcx/ingress")
int te_l2_pw_encap(struct __sk_buff *skb) {
    __u16 vid = extract_vlan_id(skb);
    struct te_l2_pw_key_v1 key = {
        .ifindex = skb->ifindex,
        .vlan = vid,
        .pad = 0,
    };
    struct te_l2_pw_v1 *pw = bpf_map_lookup_elem(&te_l2_pw_map, &key);
    if (!pw && vid != 0) {
        /* Port-mode PW (`vlan == 0`) carries tagged customer frames transparently. */
        key.vlan = 0;
        pw = bpf_map_lookup_elem(&te_l2_pw_map, &key);
    }
    if (!pw) {
        return TC_ACT_OK;
    }

    __u32 k0 = 0;
    struct te_l2_pw_stats_v1 *st = bpf_map_lookup_elem(&te_l2_pw_stats, &k0);

    if (pw->abi_version != TE_L2_ABI_VERSION) {
        if (st)
            st->encap_err += 1;
        return TC_ACT_SHOT;
    }
    if ((pw->flags & TE_L2_FLAG_DROP) != 0 || pw->oif_ifindex == 0) {
        return TC_ACT_SHOT;
    }

    /* Snapshot fields before helpers that invalidate packet pointers. */
    struct te_l2_pw_v1 cfg = *pw;

    __u8 insert_hw_vlan = 0;
    __be16 saved_vlan_proto = 0;
    __be16 saved_vlan_tci = 0;
    __u8 inner_macs[12] = {};

    if ((cfg.flags & TE_L2_FLAG_VLAN_STRIP) != 0) {
        if (bpf_skb_vlan_pop(skb) < 0) {
            if (st)
                st->encap_err += 1;
            return TC_ACT_SHOT;
        }
    } else if (skb->vlan_present) {
        /* Materialize HW-accelerated inner 802.1Q tag inline while clearing outer skb->vlan_present.
         * (Note: `bpf_skb_vlan_push` + `bpf_skb_vlan_pop` would pull the inline tag right back into
         * `skb->vlan_tci`, so we clear hwaccel via pop and write the 4 B tag inline with the outer header.) */
        saved_vlan_proto = skb->vlan_proto ? (__be16)skb->vlan_proto : bpf_htons(ETH_P_8021Q);
        saved_vlan_tci = bpf_htons((__u16)skb->vlan_tci);
        if (bpf_skb_load_bytes(skb, 0, inner_macs, 12) < 0 || bpf_skb_vlan_pop(skb) < 0) {
            if (st)
                st->encap_err += 1;
            return TC_ACT_SHOT;
        }
        insert_hw_vlan = 1;
    }

    __u32 frame_len = skb->len + (insert_hw_vlan ? 4u : 0u);
    __u32 gso_size = skb->gso_size;
    if (gso_size > 0) {
        if (st)
            st->gso_pkts += 1;
        __u32 est_seg_frame = gso_size + estimate_gso_hdr_len(skb) + (insert_hw_vlan ? 4u : 0u);
        if (cfg.max_frame > 0 && est_seg_frame > cfg.max_frame) {
            if (st)
                st->dropped_max_frame += 1;
            return TC_ACT_SHOT;
        }
    } else if (cfg.max_frame > 0 && frame_len > cfg.max_frame) {
        if (st)
            st->dropped_max_frame += 1;
        return TC_ACT_SHOT;
    }

    if (cfg.hdr_len == 54 && cfg.n_segs == 1) {
        __u32 payload_u32 = frame_len;
        if (payload_u32 > 65535u && gso_size == 0) {
            if (st)
                st->encap_err += 1;
            return TC_ACT_SHOT;
        }
        __u16 payload_len = payload_u32 <= 65535u ? (__u16)payload_u32 : 0;
        if (!insert_hw_vlan) {
            if (bpf_skb_change_head(skb, 54, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
            struct outer_54 hdr = {};
            fill_outer_eth_ip6(&hdr.eth, &hdr.ip6, &cfg, payload_len, IPPROTO_ETHERNET);
            if (bpf_skb_store_bytes(skb, 0, &hdr, 54, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
        } else {
            if (bpf_skb_change_head(skb, 58, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
            struct outer_54_vlan hdr = {};
            fill_outer_eth_ip6(&hdr.eth, &hdr.ip6, &cfg, payload_len, IPPROTO_ETHERNET);
            __builtin_memcpy(hdr.inner_macs, inner_macs, 12);
            hdr.vlan_proto = saved_vlan_proto;
            hdr.vlan_tci = saved_vlan_tci;
            if (bpf_skb_store_bytes(skb, 0, &hdr, 70, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
        }
    } else if (cfg.hdr_len == 78 && cfg.n_segs == 2) {
        __u32 payload_u32 = frame_len + 24u;
        if (payload_u32 > 65535u && gso_size == 0) {
            if (st)
                st->encap_err += 1;
            return TC_ACT_SHOT;
        }
        __u16 payload_len = payload_u32 <= 65535u ? (__u16)payload_u32 : 0;
        if (!insert_hw_vlan) {
            if (bpf_skb_change_head(skb, 78, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
            struct outer_78 hdr = {};
            fill_outer_eth_ip6(&hdr.eth, &hdr.ip6, &cfg, payload_len, IPPROTO_ROUTING);
            hdr.srh.nexthdr = IPPROTO_ETHERNET;
            hdr.srh.hdrlen = 2; /* (2 + 1) * 8 = 24 B */
            hdr.srh.type = 4;   /* SRH */
            hdr.srh.segments_left = 1;
            hdr.srh.first_segment = 0; /* Reduced SRH: segs[0] in DA, segs[1] in srh.seg0 */
            __builtin_memcpy(hdr.srh.seg0, cfg.segs[1], 16);
            if (bpf_skb_store_bytes(skb, 0, &hdr, 78, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
        } else {
            if (bpf_skb_change_head(skb, 82, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
            struct outer_78_vlan hdr = {};
            fill_outer_eth_ip6(&hdr.eth, &hdr.ip6, &cfg, payload_len, IPPROTO_ROUTING);
            hdr.srh.nexthdr = IPPROTO_ETHERNET;
            hdr.srh.hdrlen = 2;
            hdr.srh.type = 4;
            hdr.srh.segments_left = 1;
            hdr.srh.first_segment = 0;
            __builtin_memcpy(hdr.srh.seg0, cfg.segs[1], 16);
            __builtin_memcpy(hdr.inner_macs, inner_macs, 12);
            hdr.vlan_proto = saved_vlan_proto;
            hdr.vlan_tci = saved_vlan_tci;
            if (bpf_skb_store_bytes(skb, 0, &hdr, 94, 0) < 0) {
                if (st)
                    st->encap_err += 1;
                return TC_ACT_SHOT;
            }
        }
    } else {
        /* hdr_len == 94 (c = 3) is ABI-reserved and rejected in v0.7.0; any mismatch drops. */
        if (st)
            st->encap_err += 1;
        return TC_ACT_SHOT;
    }

    if (st)
        st->passed += 1;
    __u64 rflags = (cfg.flags & TE_L2_FLAG_REDIRECT_EGRESS) ? 0 : BPF_F_INGRESS;
    return bpf_redirect(cfg.oif_ifindex, rflags);
}

char _license[] SEC("license") = "MIT";
