// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room TC eBPF classifier & per-OIF/Color counter for veer.
//
// Program 1 (`te_tc_classify_eth`): attached at ingress of `veth-te` inside `netns: srv6-lab`.
//   Classifies IPv4 packets by:
//     1) exact flow rule (dst_ip, proto, dst_port) then wildcard (0, proto, dst_port)
//     2) explicit DSCP table entry (`dscp_map[dscp]`)
//     3) IPv4 LPM trie (`lpm_rules_v4`)
//     4) default color (`config_map[0]`)
//   Sets `skb->mark = color` and updates per-CPU `color_stats`.
//   Non-IP frames (e.g., ARP) and ICMPv6 NDP (types 133..136) pass untouched.
//
// Program 2 (`te_tc_oif_counter_l3`): attached at egress of L3 tunnel interfaces
//   (`wg-*`, `gre-*`) inside `netns: srv6-lab` (no Ethernet header).
//   Separates probe/LSA/S-BFD traffic (UDP 52010/52030 or `config_map[1]`) into bucket 0
//   from service traffic bucketed by `skb->mark` (10/20/30, else 99).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

#define DEFAULT_PROBE_PORT 52010
#define DEFAULT_SBFD_PORT  52030
#define IPPROTO_ROUTING    43

struct flow_key {
    __be32 dst_ip;
    __be16 dst_port;
    __u8 proto;
    __u8 pad;
};

struct lpm_v4_key {
    __u32 prefixlen;
    __be32 addr;
};

struct lpm_v6_key {
    __u32 prefixlen;
    __u8 addr[16];
};

struct rule_val {
    __u32 color;
    __u32 rule_id;
};

struct pkt_stat {
    __u64 packets;
    __u64 bytes;
};

struct oif_key {
    __u32 ifindex;
    __u32 bucket;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct flow_key);
    __type(value, struct rule_val);
} flow_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 512);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, struct rule_val);
} lpm_rules_v4 SEC(".maps");

/* Configured SRv6 locator blocks accepted as internal tenant destinations. Userspace must
 * populate this map and set config_map[3] bit 3 before non-NDP IPv6 traffic is admitted. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 64);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v6_key);
    __type(value, __u32);
} blocked_sid_prefixes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} dscp_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} config_map SEC(".maps");

/* Per-CPU slot mapping:
 *   0 = unclassified / bypassed
 *   1 = Color 10
 *   2 = Color 20
 *   3 = Color 30
 *   4 = other non-zero color
 *   5 = security drops (tenant SRv6 injection / control-plane port access)
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, struct pkt_stat);
} color_stats SEC(".maps");

/* H18 (`v0.7.0` PR 7): 256-slot per-CPU OIF stats array (256 slots * 5 buckets = 1280 entries).
 * Slots 0..=254 are assigned deterministically by userspace via `oif_slot_by_ifindex`
 * (`BPF_F_RDONLY_PROG`); slot 255 is the overflow bucket exported as `iface="other"`.
 * Eliminates the v0.6 32-slot modulo aliasing and program-side array write.
 * Bucket index mapping:
 *   0 = probe/LSA/S-BFD (UDP control plane)
 *   1 = Color 10
 *   2 = Color 20
 *   3 = Color 30
 *   4 = other / unmarked (99)
 */
#define TE_OIF_SLOTS         256u
#define TE_OIF_OVERFLOW_SLOT 255u

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1280);
    __type(key, __u32);
    __type(value, struct pkt_stat);
} oif_stats SEC(".maps");

/* Program-read-only hash mapping kernel ifindex -> assigned slot in 0..=254 (populated by veerd). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, TE_OIF_SLOTS);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, __u32);
} oif_slot_by_ifindex SEC(".maps");

static __always_inline __u32 color_to_slot(__u32 color) {
    if (color == 10)
        return 1;
    if (color == 20)
        return 2;
    if (color == 30)
        return 3;
    if (color == 0)
        return 0;
    return 4;
}

static __always_inline void bump_color_stat(__u32 color, __u32 len) {
    __u32 slot = color_to_slot(color);
    struct pkt_stat *st = bpf_map_lookup_elem(&color_stats, &slot);
    if (st) {
        st->packets += 1;
        st->bytes += len;
    }
}

static __always_inline __u32 bucket_to_idx(__u32 bucket) {
    if (bucket == 0)
        return 0;
    if (bucket == 10)
        return 1;
    if (bucket == 20)
        return 2;
    if (bucket == 30)
        return 3;
    return 4;
}

static __always_inline void bump_oif_stat(__u32 ifindex, __u32 bucket, __u32 len) {
    __u32 *mapped = bpf_map_lookup_elem(&oif_slot_by_ifindex, &ifindex);
    __u32 idx_slot = TE_OIF_OVERFLOW_SLOT;
    if (mapped && *mapped < TE_OIF_OVERFLOW_SLOT) {
        idx_slot = *mapped;
    }
    __u32 slot = (idx_slot * 5u) + bucket_to_idx(bucket);
    struct pkt_stat *st = bpf_map_lookup_elem(&oif_stats, &slot);
    if (st) {
        st->packets += 1;
        st->bytes += len;
    }
}

/* P1-1/P1-4: Inverted known-empty bitmap in config_map[3]:
 *   bit0 = flow_exact_empty, bit1 = flow_wild_empty, bit2 = lpm_empty.
 * Zero (fresh or reloaded array map) means ALL lookups enabled! */
static __always_inline __u32 get_feature_flags(void) {
    __u32 idx = 3;
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    return val ? (0x7u & ~(*val)) : 0x7u;
}

static __always_inline __u32 get_default_color(void) {
    __u32 idx = 0;
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    return val ? *val : 0;
}

static __always_inline void bump_security_drop(__u32 len) {
    __u32 slot = 5;
    struct pkt_stat *st = bpf_map_lookup_elem(&color_stats, &slot);
    if (st) {
        st->packets += 1;
        st->bytes += len;
    }
}

static __always_inline __u16 get_probe_port(void) {
    __u32 idx = 1;
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    if (val && *val > 0 && *val <= 65535)
        return (__u16)(*val);
    return DEFAULT_PROBE_PORT;
}

static __always_inline __u16 get_sbfd_port(void) {
    __u32 idx = 2;
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    if (val && *val > 0 && *val <= 65535)
        return (__u16)(*val);
    return DEFAULT_SBFD_PORT;
}

static __always_inline int is_tenant_sid_block(const struct ipv6hdr *ip6) {
    __u32 idx = 3;
    __u32 *state = bpf_map_lookup_elem(&config_map, &idx);
    /* Fail closed while the configured prefix map is empty or has not been committed. */
    if (!state || !(*state & (1u << 3)))
        return 1;
    struct lpm_v6_key key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, ip6->daddr.in6_u.u6_addr8, sizeof(key.addr));
    return bpf_map_lookup_elem(&blocked_sid_prefixes, &key) != NULL;
}

/* Returns 0xFFFFFFFF to signal TC_ACT_SHOT (security drop). */
static __always_inline __u32 classify_ipv4(struct __sk_buff *skb, void *data, void *data_end, __u32 l3_off) {
    struct iphdr *ip = data + l3_off;
    if ((void *)(ip + 1) > data_end)
        return 0;
    if (ip->ihl < 5)
        return 0;

    __u32 ip_hdr_len = (__u32)ip->ihl * 4;
    __u32 l4_off = l3_off + ip_hdr_len;
    __be32 dst_ip = ip->daddr;
    __u8 proto = ip->protocol;
    __u32 dscp = ((__u32)ip->tos >> 2) & 0x3f;
    __be16 dst_port = 0;

    __u32 feat = get_feature_flags();
    __u16 is_frag = bpf_ntohs(ip->frag_off) & 0x3fff;
    if (is_frag == 0) {
        if (proto == IPPROTO_TCP && (feat & 0x3u)) {
            if (ip->ihl == 5 && (void *)((__u8 *)ip + 20 + sizeof(struct tcphdr)) <= data_end) {
                struct tcphdr *th = (struct tcphdr *)((__u8 *)ip + 20);
                dst_port = th->dest;
            } else {
                __u32 dport_off = l4_off + __builtin_offsetof(struct tcphdr, dest);
                if (bpf_skb_load_bytes(skb, dport_off, &dst_port, sizeof(dst_port)) != 0)
                    dst_port = 0;
            }
        } else if (proto == IPPROTO_UDP) {
            if (ip->ihl == 5 && (void *)((__u8 *)ip + 20 + sizeof(struct udphdr)) <= data_end) {
                struct udphdr *uh = (struct udphdr *)((__u8 *)ip + 20);
                dst_port = uh->dest;
            } else {
                __u32 dport_off = l4_off + __builtin_offsetof(struct udphdr, dest);
                if (bpf_skb_load_bytes(skb, dport_off, &dst_port, sizeof(dst_port)) != 0)
                    dst_port = 0;
            }
            __u16 dport_h = bpf_ntohs(dst_port);
            if (dport_h != 0 && (dport_h == get_probe_port() || dport_h == get_sbfd_port())) {
                /* Block tenant access to in-band probe/LSA and S-BFD reflector ports (M4). */
                return 0xFFFFFFFFu;
            }
        }
    }

    /* 1) Flow rules (short-circuited when feature bits are clear). */
    if (is_frag == 0 && dst_port != 0 && (feat & 0x3u)) {
        struct flow_key fk = {
            .dst_ip = dst_ip,
            .dst_port = dst_port,
            .proto = proto,
            .pad = 0,
        };
        if (feat & 0x1u) {
            struct rule_val *rv = bpf_map_lookup_elem(&flow_rules, &fk);
            if (rv && rv->color != 0)
                return rv->color;
        }
        if (feat & 0x2u) {
            fk.dst_ip = 0;
            struct rule_val *rv = bpf_map_lookup_elem(&flow_rules, &fk);
            if (rv && rv->color != 0)
                return rv->color;
        }
    }

    /* 2) Explicit DSCP rule. */
    __u32 *dscp_color = bpf_map_lookup_elem(&dscp_map, &dscp);
    if (dscp_color && *dscp_color != 0)
        return *dscp_color;

    /* 3) IPv4 LPM trie rule (short-circuited when bit2 is clear). */
    if (feat & 0x4u) {
        struct lpm_v4_key lk = {
            .prefixlen = 32,
            .addr = dst_ip,
        };
        struct rule_val *lv = bpf_map_lookup_elem(&lpm_rules_v4, &lk);
        if (lv && lv->color != 0)
            return lv->color;
    }

    /* 4) Fallback default color. */
    (void)skb;
    return get_default_color();
}

static __always_inline int is_icmpv6_ndp(void *data, void *data_end, __u32 l4_off) {
    __u8 *icmp_type = data + l4_off;
    if ((void *)(icmp_type + 1) > data_end)
        return 0;
    return (*icmp_type >= 133 && *icmp_type <= 136);
}

SEC("tc")
int te_tc_classify_eth(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    __u32 color = 0;

    if (h_proto == ETH_P_IP) {
        color = classify_ipv4(skb, data, data_end, sizeof(*eth));
        if (color == 0xFFFFFFFFu) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
    } else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = data + sizeof(*eth);
        if ((void *)(ip6 + 1) > data_end)
            return TC_ACT_OK;
        /* Tenant SRv6 injection protection: check the SID destination before the narrow NDP
         * exemption. NDP is accepted only with the kernel-required hop limit 255 and never when
         * the destination itself is an internal SID block. */
        if (ip6->nexthdr == IPPROTO_ROUTING || is_tenant_sid_block(ip6)) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
        if (ip6->nexthdr == IPPROTO_ICMPV6 && ip6->hop_limit == 255 &&
            is_icmpv6_ndp(data, data_end, sizeof(*eth) + sizeof(*ip6))) {
            return TC_ACT_OK;
        }
        __u32 tc_byte = ((__u32)ip6->priority << 4) | ((__u32)ip6->flow_lbl[0] >> 4);
        __u32 dscp = (tc_byte >> 2) & 0x3f;
        __u32 *dscp_color = bpf_map_lookup_elem(&dscp_map, &dscp);
        if (dscp_color && *dscp_color != 0)
            color = *dscp_color;
        else
            color = get_default_color();
    } else {
        /* Non-IP frames (ARP, etc.) pass untouched. */
        return TC_ACT_OK;
    }

    if (color != 0) {
        skb->mark = color;
        bump_color_stat(color, skb->len);
    } else {
        bump_color_stat(0, skb->len);
    }
    return TC_ACT_OK;
}

SEC("tc")
int te_tc_oif_counter_l3(struct __sk_buff *skb) {
    __u16 proto = bpf_ntohs(skb->protocol);
    __u32 bucket = 99;

    if (proto == ETH_P_IP) {
        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        struct iphdr *ip = data;
        if ((void *)(ip + 1) <= data_end && ip->ihl >= 5 && ip->protocol == IPPROTO_UDP &&
            (bpf_ntohs(ip->frag_off) & 0x1fff) == 0) {
            __u16 sport = 0, dport = 0;
            int got_ports = 0;
            if (ip->ihl == 5 && (void *)((__u8 *)ip + 20 + 4) <= data_end) {
                __be16 *ps = (__be16 *)((__u8 *)ip + 20);
                sport = bpf_ntohs(ps[0]);
                dport = bpf_ntohs(ps[1]);
                got_ports = 1;
            } else {
                __u32 l4_off = (__u32)ip->ihl * 4;
                __be16 ports[2] = {0, 0};
                if (bpf_skb_load_bytes(skb, l4_off, ports, sizeof(ports)) == 0) {
                    sport = bpf_ntohs(ports[0]);
                    dport = bpf_ntohs(ports[1]);
                    got_ports = 1;
                }
            }
            if (got_ports) {
                __u16 pport = get_probe_port();
                __u16 sport_sbfd = get_sbfd_port();
                if (sport == pport || dport == pport ||
                    sport == sport_sbfd || dport == sport_sbfd) {
                    bucket = 0;
                    bump_oif_stat(skb->ifindex, bucket, skb->len);
                    return TC_ACT_OK;
                }
            }
        }
    }

    __u32 mark = skb->mark;
    if (mark == 10 || mark == 20 || mark == 30) {
        bucket = mark;
    } else {
        bucket = 99;
    }
    bump_oif_stat(skb->ifindex, bucket, skb->len);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual MIT/GPL";
