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
//   Dropped and counted in `color_stats[5]`: MPLS frames, tenant IPv6 into a configured SID block or with a
//   routing header, UDP to the probe and S-BFD ports, a frame that still carries a VLAN tag in
//   band (the kernel has taken one tag off before this hook, so that is a stacked tag, and the
//   stack would strip priority tags and deliver the packet unseen), a frame too short for its
//   IPv4 header (options included) or IPv6 header, IPv4 UDP without a whole UDP header, and
//   packets that carry another packet (IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP): all of them, or
//   with config_map[3] bit 4 only those addressed to where a tunnel can end.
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
#define TE_IPPROTO_L2TP    115
#define TE_IPPROTO_MPLS    137

/* What has to be in the linear area for the reads through packet pointers: the Ethernet header,
 * then the fixed IPv4 or IPv6 header. Everything behind them is read with bpf_skb_load_bytes or
 * behind its own bounds check. A TCP segment from a local stack keeps its headers linear and its
 * payload in page fragments, so asking for more than the headers would pull on every such packet. */
#define TE_LINEAR_IPV4 ((__u32)(sizeof(struct ethhdr) + sizeof(struct iphdr)))
#define TE_LINEAR_IPV6 ((__u32)(sizeof(struct ethhdr) + sizeof(struct ipv6hdr)))
#define TE_SHOT      0xFFFFFFFFu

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

/* SRv6 locator blocks that a tenant must not address, from the configuration. Userspace populates
 * this map and then sets config_map[3] bit 3; until that bit is set the two default blocks apply. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 64);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v6_key);
    __type(value, __u32);
} blocked_sid_prefixes SEC(".maps");

/* Addresses at which this node (or a configured neighbor) takes a tunnel packet apart. Used only
 * while config_map[3] bit 4 is set; without it every tenant tunnel packet is dropped. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u32);
} tunnel_ends_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v6_key);
    __type(value, __u32);
} tunnel_ends_v6 SEC(".maps");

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
    /* Until userspace commits the configured prefixes, drop what releases up to v0.8.1 drop: the
     * default blocks fd7e:7e00::/32 and fd7e:7e0f::/32. An older veerd never commits the map, so
     * dropping everything here would cut tenant IPv6 on a node whose classifier is upgraded first. */
    if (!state || !(*state & (1u << 3))) {
        const __u8 *d = ip6->daddr.in6_u.u6_addr8;
        return d[0] == 0xfd && d[1] == 0x7e && d[2] == 0x7e && (d[3] == 0x00 || d[3] == 0x0f);
    }
    struct lpm_v6_key key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, ip6->daddr.in6_u.u6_addr8, sizeof(key.addr));
    return bpf_map_lookup_elem(&blocked_sid_prefixes, &key) != NULL;
}

/* IP protocols that carry a packet inside another without UDP: the classifier sees the outer header
 * only, and the inner packet comes out behind it where the tunnel ends. */
static __always_inline int is_tunnel_proto(__u8 proto) {
    return proto == IPPROTO_IPIP || proto == IPPROTO_IPV6 || proto == IPPROTO_GRE ||
        proto == TE_IPPROTO_L2TP || proto == TE_IPPROTO_MPLS;
}

static __always_inline int tunnels_only_by_end(void) {
    __u32 idx = 3;
    __u32 *state = bpf_map_lookup_elem(&config_map, &idx);
    return state && (*state & (1u << 4));
}

static __always_inline int is_blocked_tunnel_v4(__be32 daddr) {
    if (!tunnels_only_by_end())
        return 1;
    /* Multicast can end anywhere; limited broadcast, and a packet from 0.0.0.0 to 0.0.0.0, are
     * delivered locally without a route that says so. */
    if (daddr == 0 || daddr == 0xffffffffu || (bpf_ntohl(daddr) >> 28) == 0xe)
        return 1;
    struct lpm_v4_key key = { .prefixlen = 32, .addr = daddr };
    return bpf_map_lookup_elem(&tunnel_ends_v4, &key) != NULL;
}

static __always_inline int is_blocked_tunnel_v6(const struct ipv6hdr *ip6) {
    if (!tunnels_only_by_end() || ip6->daddr.in6_u.u6_addr8[0] == 0xff)
        return 1;
    struct lpm_v6_key key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, ip6->daddr.in6_u.u6_addr8, sizeof(key.addr));
    return bpf_map_lookup_elem(&tunnel_ends_v6, &key) != NULL;
}

/* Returns TE_SHOT to signal TC_ACT_SHOT (security drop). The caller has made the fixed IPv4
 * header linear, so one that is still out of reach is missing from the packet. */
static __always_inline __u32 classify_ipv4(struct __sk_buff *skb, void *data, void *data_end, __u32 l3_off) {
    struct iphdr *ip = data + l3_off;
    if ((void *)(ip + 1) > data_end)
        return TE_SHOT;
    if (ip->ihl < 5)
        return TE_SHOT;

    __u32 ip_hdr_len = (__u32)ip->ihl * 4;
    __u32 l4_off = l3_off + ip_hdr_len;
    /* The options belong to the header: a frame or a total length that ends inside them is cut. */
    if (skb->len < l4_off)
        return TE_SHOT;
    /* A GSO packet larger than 64 KiB (BIG TCP, or a tunnel that carries it) has a total length of
     * 0 in its header, and the length is that of the buffer. The kernel accepts this for TCP
     * segments only; other packets are left for it to reject. */
    __u32 tot_len = bpf_ntohs(ip->tot_len);
    if (tot_len == 0 && skb->gso_size != 0)
        tot_len = skb->len - l3_off;
    if (tot_len < ip_hdr_len)
        return TE_SHOT;
    __be32 dst_ip = ip->daddr;
    __u8 proto = ip->protocol;
    __u32 dscp = ((__u32)ip->tos >> 2) & 0x3f;
    __be16 dst_port = 0;
    /* Every fragment names the protocol, so this holds for fragments too. */
    if (is_tunnel_proto(proto) && is_blocked_tunnel_v4(dst_ip))
        return TE_SHOT;

    __u32 feat = get_feature_flags();
    __u16 frag_off = bpf_ntohs(ip->frag_off);
    __u16 frag_offset = frag_off & 0x1fffu;
    /* Port rules apply to whole datagrams only: a later fragment has no port, and the fragments
     * of one datagram must not get different colors. The control-port drop below also covers a
     * first fragment, without which the datagram cannot be reassembled. */
    int whole = (frag_off & 0x3fffu) == 0;
    if (frag_offset == 0) {
        /* A port beyond the total length is Ethernet padding, not a port. */
        if (proto == IPPROTO_TCP && whole && (feat & 0x3u) && tot_len >= ip_hdr_len + 4) {
            if (ip->ihl == 5 && (void *)((__u8 *)ip + 20 + sizeof(struct tcphdr)) <= data_end) {
                struct tcphdr *th = (struct tcphdr *)((__u8 *)ip + 20);
                dst_port = th->dest;
            } else {
                __u32 dport_off = l4_off + __builtin_offsetof(struct tcphdr, dest);
                if (bpf_skb_load_bytes(skb, dport_off, &dst_port, sizeof(dst_port)) != 0)
                    dst_port = 0;
            }
        } else if (proto == IPPROTO_UDP) {
            /* A UDP header that the IPv4 total length or the frame does not hold cannot be
             * checked against the control ports, so it is not let through. The length check
             * also keeps Ethernet padding from being read as a port. */
            if (tot_len < ip_hdr_len + sizeof(struct udphdr) ||
                skb->len < l4_off + sizeof(struct udphdr))
                return TE_SHOT;
            if (ip->ihl == 5 && (void *)((__u8 *)ip + 20 + sizeof(struct udphdr)) <= data_end) {
                struct udphdr *uh = (struct udphdr *)((__u8 *)ip + 20);
                dst_port = uh->dest;
            } else {
                __u32 dport_off = l4_off + __builtin_offsetof(struct udphdr, dest);
                if (bpf_skb_load_bytes(skb, dport_off, &dst_port, sizeof(dst_port)) != 0)
                    return TE_SHOT;
            }
            __u16 dport_h = bpf_ntohs(dst_port);
            if (dport_h != 0 && (dport_h == get_probe_port() || dport_h == get_sbfd_port())) {
                /* Block tenant access to in-band probe/LSA and S-BFD reflector ports (M4). */
                return TE_SHOT;
            }
        }
    }

    /* 1) Flow rules (short-circuited when feature bits are clear). */
    if (whole && dst_port != 0 && (feat & 0x3u)) {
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

static __always_inline int is_icmpv6_ndp(struct __sk_buff *skb, void *data, void *data_end, __u32 l4_off) {
    __u8 *direct = data + l4_off;
    __u8 icmp[2];
    if ((void *)(direct + 2) <= data_end) {
        icmp[0] = direct[0];
        icmp[1] = direct[1];
    } else if (bpf_skb_load_bytes(skb, l4_off, icmp, sizeof(icmp)) != 0) {
        return 0;
    }
    return (icmp[0] >= 133 && icmp[0] <= 136 && icmp[1] == 0);
}

static __always_inline int is_ndp_destination(const struct ipv6hdr *ip6) {
    __u16 first = bpf_ntohs(ip6->daddr.in6_u.u6_addr16[0]);
    return ((first & 0xffc0u) == 0xfe80u) || ip6->daddr.in6_u.u6_addr8[0] == 0xff;
}

#define TE_V6_PASS   0
#define TE_V6_DROP   1 /* a routing header, or a chain that cannot be walked */
#define TE_V6_TUNNEL 2 /* carries another packet */

static __always_inline int ipv6_payload_kind(__u8 next) {
    return is_tunnel_proto(next) ? TE_V6_TUNNEL : TE_V6_PASS;
}

/* Walk a bounded IPv6 extension-header chain and fail closed on malformed headers. */
static __always_inline int walk_ipv6_headers(struct __sk_buff *skb, const struct ipv6hdr *ip6) {
    __u8 next = ip6->nexthdr;
    __u32 off = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
    /* Ethernet padding is part of skb->len but not part of the IPv6 packet. BIG TCP uses a zero
     * payload_len and carries the actual length in the GSO skb, which is the one exception. */
    __u32 end = skb->len;
    __u32 payload_len = bpf_ntohs(ip6->payload_len);
    if (payload_len != 0) {
        __u32 ip_end = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + payload_len;
        if (ip_end > end)
            return TE_V6_DROP;
        end = ip_end;
    } else if (skb->gso_size == 0) {
        end = off; /* no payload: anything that announces a header in it is dropped below */
    }
#pragma unroll
    for (int i = 0; i < 6; i++) {
        if (next == IPPROTO_ROUTING)
            return TE_V6_DROP;
        if (next != IPPROTO_HOPOPTS && next != IPPROTO_DSTOPTS && next != IPPROTO_FRAGMENT &&
            next != IPPROTO_AH)
            return ipv6_payload_kind(next);
        __u8 hdr[8] = {};
        if (off + sizeof(hdr) > end || bpf_skb_load_bytes(skb, off, hdr, sizeof(hdr)) != 0)
            return TE_V6_DROP;
        __u8 current = next;
        next = hdr[0];
        __u32 len = current == IPPROTO_FRAGMENT ? 8 :
            (current == IPPROTO_AH ? ((__u32)hdr[1] + 2) * 4 : ((__u32)hdr[1] + 1) * 8);
        if (len < 8 || off + len > end)
            return TE_V6_DROP;
        /* Behind the fragment header of a later fragment comes payload, not another header. The
         * first fragment is walked in full, and the packet cannot be reassembled without it. */
        if (current == IPPROTO_FRAGMENT && (hdr[2] != 0 || (hdr[3] & 0xf8) != 0))
            return next == IPPROTO_ROUTING ? TE_V6_DROP : ipv6_payload_kind(next);
        off += len;
    }
    return TE_V6_DROP;
}

SEC("tc")
int te_tc_classify_eth(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    /* Headers may sit in page fragments (a nonlinear skb). They are pulled into the linear area
     * only when they are not there, so that a check against data_end below fails only for bytes
     * the packet does not have. */
    if (data + sizeof(struct ethhdr) > data_end) {
        if (skb->len < sizeof(struct ethhdr) || bpf_skb_pull_data(skb, sizeof(struct ethhdr)) != 0) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        bump_security_drop(skb->len);
        return TC_ACT_SHOT;
    }
    __u16 h_proto = bpf_ntohs(eth->h_proto);
    __u32 color = 0;

    __u32 need = h_proto == ETH_P_IP ? TE_LINEAR_IPV4 : (h_proto == ETH_P_IPV6 ? TE_LINEAR_IPV6 : 0);
    if (need && data + need > data_end) {
        /* A frame shorter than the header its EtherType announces, or a pull that fails. */
        if (skb->len < need || bpf_skb_pull_data(skb, need) != 0) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }

    if (h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD) {
        /* The kernel moves the outer tag out of the frame before this hook. A tag still in the
         * frame is a second one: behind it the IP header would go unchecked, while the stack
         * strips priority tags (VLAN 0) and delivers the packet. */
        bump_security_drop(skb->len);
        return TC_ACT_SHOT;
    } else if (h_proto == ETH_P_IP) {
        color = classify_ipv4(skb, data, data_end, sizeof(struct ethhdr));
        if (color == TE_SHOT) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
    } else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = data + sizeof(struct ethhdr);
        if ((void *)(ip6 + 1) > data_end) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
        /* NDP is accepted only for link-local or multicast destinations, with the kernel-required
         * hop limit and an RFC 4861 code of zero. */
        if (ip6->nexthdr == IPPROTO_ICMPV6 && ip6->hop_limit == 255 && is_ndp_destination(ip6) &&
            is_icmpv6_ndp(skb, data, data_end, sizeof(struct ethhdr) + sizeof(*ip6))) {
            return TC_ACT_OK;
        }
        int kind = walk_ipv6_headers(skb, ip6);
        if (kind == TE_V6_DROP || is_tenant_sid_block(ip6) ||
            (kind == TE_V6_TUNNEL && is_blocked_tunnel_v6(ip6))) {
            bump_security_drop(skb->len);
            return TC_ACT_SHOT;
        }
        __u32 tc_byte = ((__u32)ip6->priority << 4) | ((__u32)ip6->flow_lbl[0] >> 4);
        __u32 dscp = (tc_byte >> 2) & 0x3f;
        __u32 *dscp_color = bpf_map_lookup_elem(&dscp_map, &dscp);
        if (dscp_color && *dscp_color != 0)
            color = *dscp_color;
        else
            color = get_default_color();
    } else if (h_proto == ETH_P_MPLS_UC || h_proto == ETH_P_MPLS_MC) {
        /* The packet behind the labels goes unchecked, and labels are this node's to push. */
        bump_security_drop(skb->len);
        return TC_ACT_SHOT;
    } else {
        /* Other non-IP frames (ARP, etc.) pass untouched. */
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

char _license[] SEC("license") = "MIT";
