// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room single-core 64 B XDP benchmark programs.
// Three workloads:
//   1) xdp_ipv6_fwd:   IPv6 hop_limit decrement + L2 rewrite + DEVMAP redirect
//   2) xdp_srv6_encap: bpf_xdp_adjust_head(-40) SRv6 NEXT-C-SID encap + DEVMAP redirect
//   3) xdp_srv6_end:   RFC 8986 NEXT-C-SID 16-bit left-shift in-place + DEVMAP redirect
//
// In BPF_PROG_TEST_RUN (when tx_port[0] is unset), bpf_redirect_map returns XDP_DROP
// (configured as fallback flag) so pure single-core CPU cost is measured cleanly.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct xdp_cfg {
    __u8 dst_mac[6];
    __u8 src_mac[6];
    __u8 outer_src[16];
    __u8 outer_dst[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} tx_port SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_cfg);
} xdp_bench_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} xdp_bench_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&xdp_bench_stats, &idx);
    if (v)
        *v += 1;
}

static __always_inline void apply_macs(struct ethhdr *eth, const struct xdp_cfg *cfg) {
    if (!cfg)
        return;
    __builtin_memcpy(eth->h_dest, cfg->dst_mac, 6);
    __builtin_memcpy(eth->h_source, cfg->src_mac, 6);
}

SEC("xdp")
int xdp_ipv6_fwd(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IPV6))
        return XDP_PASS;

    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
        return XDP_DROP;
    if (ip6->hop_limit <= 1)
        return XDP_DROP;
    ip6->hop_limit -= 1;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    apply_macs(eth, cfg);
    bump_stat(0);

    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

SEC("xdp")
int xdp_srv6_encap(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *old_eth = data;
    if ((void *)(old_eth + 1) > data_end)
        return XDP_DROP;

    __u16 inner_proto = old_eth->h_proto;
    __u8 nexthdr;
    __u16 payload_len;
    if (inner_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *inner6 = (void *)(old_eth + 1);
        if ((void *)(inner6 + 1) > data_end)
            return XDP_DROP;
        nexthdr = 41; /* IPv6-in-IPv6 */
        payload_len = bpf_ntohs(inner6->payload_len) + sizeof(*inner6);
    } else if (inner_proto == bpf_htons(ETH_P_IP)) {
        const __u8 *ip4 = (const __u8 *)(old_eth + 1);
        if ((void *)(ip4 + 20) > data_end)
            return XDP_DROP;
        nexthdr = 4; /* IPv4-in-IPv6 */
        /* P2-7: Read IPv4 tot_len instead of data_end so 64 B padded frames stay exact. */
        __u16 tot_len = ((__u16)ip4[2] << 8) | ip4[3];
        payload_len = (tot_len >= 20) ? tot_len : (__u16)(data_end - (void *)ip4);
    } else {
        return XDP_PASS;
    }

    /* P2-7: Lightweight flow label hash over inner header bytes for ECMP/RSS spread. */
    __u32 inner_hash = 0;
    {
        const __u8 *l3 = (const __u8 *)(old_eth + 1);
        if ((void *)(l3 + 20) <= data_end) {
            __u32 s = ((__u32)l3[12] << 24) | ((__u32)l3[13] << 16) | ((__u32)l3[14] << 8) | l3[15];
            __u32 d = ((__u32)l3[16] << 24) | ((__u32)l3[17] << 16) | ((__u32)l3[18] << 8) | l3[19];
            inner_hash = (s ^ (d * 2654435761u)) & 0x000fffffu;
        }
    }

    __u8 saved_macs[12];
    __builtin_memcpy(saved_macs, old_eth, 12);

    if (bpf_xdp_adjust_head(ctx, -40) != 0)
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct ipv6hdr *outer = (void *)(eth + 1);
    if ((void *)(outer + 1) > data_end)
        return XDP_DROP;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    if (cfg) {
        apply_macs(eth, cfg);
        __builtin_memcpy(&outer->saddr, cfg->outer_src, 16);
        __builtin_memcpy(&outer->daddr, cfg->outer_dst, 16);
    } else {
        __builtin_memcpy(eth, saved_macs, 12);
        __builtin_memset(&outer->saddr, 0, 16);
        __builtin_memset(&outer->daddr, 0, 16);
        outer->saddr.in6_u.u6_addr16[0] = bpf_htons(0xfd7e);
        outer->saddr.in6_u.u6_addr16[1] = bpf_htons(0x7e00);
        outer->saddr.in6_u.u6_addr16[2] = bpf_htons(0x0001);
        outer->saddr.in6_u.u6_addr16[7] = bpf_htons(0x0001);
        outer->daddr.in6_u.u6_addr16[0] = bpf_htons(0xfd7e);
        outer->daddr.in6_u.u6_addr16[1] = bpf_htons(0x7e00);
        outer->daddr.in6_u.u6_addr16[2] = bpf_htons(0x0002);
        outer->daddr.in6_u.u6_addr16[3] = bpf_htons(0x0004);
        outer->daddr.in6_u.u6_addr16[4] = bpf_htons(0xd010);
    }
    eth->h_proto = bpf_htons(ETH_P_IPV6);
    outer->version = 6;
    outer->priority = 0;
    outer->flow_lbl[0] = (__u8)((inner_hash >> 16) & 0x0f);
    outer->flow_lbl[1] = (__u8)((inner_hash >> 8) & 0xff);
    outer->flow_lbl[2] = (__u8)(inner_hash & 0xff);
    outer->payload_len = bpf_htons(payload_len);
    outer->nexthdr = nexthdr;
    outer->hop_limit = 64;

    bump_stat(1);
    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

SEC("xdp")
int xdp_srv6_end(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IPV6))
        return XDP_PASS;

    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
        return XDP_DROP;
    if (ip6->hop_limit <= 1)
        return XDP_DROP;

    /* P2-7: RFC 8986 NEXT-C-SID (lblen=32, nflen=16).
     * Hand off to kernel seg6local when next uSID is 0 or a local uDT/service function (>= 0xD000). */
    if (ip6->daddr.in6_u.u6_addr16[0] == bpf_htons(0xfd7e) &&
        ip6->daddr.in6_u.u6_addr16[1] == bpf_htons(0x7e00) &&
        ip6->daddr.in6_u.u6_addr16[2] == bpf_htons(0x0001)) {
        __u16 next_usid = bpf_ntohs(ip6->daddr.in6_u.u6_addr16[3]);
        if (next_usid == 0 || next_usid >= 0xD000)
            return XDP_PASS;
        __u64 tail = 0;
        __builtin_memcpy(&tail, &ip6->daddr.in6_u.u6_addr8[6], 8);
        __builtin_memcpy(&ip6->daddr.in6_u.u6_addr8[4], &tail, 8);
        __u16 last = ip6->daddr.in6_u.u6_addr16[7];
        ip6->daddr.in6_u.u6_addr16[6] = last;
        ip6->daddr.in6_u.u6_addr16[7] = 0;
    }
    ip6->hop_limit -= 1;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    apply_macs(eth, cfg);
    bump_stat(2);

    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

/* Receiver-side XDP sink counter for pktgen + veth benchmarks. */
SEC("xdp")
int xdp_rx_drop_count(struct xdp_md *ctx) {
    (void)ctx;
    bump_stat(3);
    return XDP_DROP;
}

/*
 * Tier 2 BPF_PROG_TEST_RUN variants.
 * Non-live BPF_PROG_TEST_RUN reuses the same mutated xdp_buff across all
 * repeat iterations, so these programs keep header invariants intact after
 * performing the real forwarding work (never short-circuiting on hop_limit<=1
 * or overflowing headroom).
 */

SEC("xdp")
int xdp_tr_ipv6_fwd(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IPV6))
        return XDP_PASS;

    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
        return XDP_DROP;
    if (ip6->hop_limit <= 1)
        return XDP_DROP;
    ip6->hop_limit -= 1;
    if (ip6->hop_limit <= 2)
        ip6->hop_limit = 64;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    apply_macs(eth, cfg);
    bump_stat(0);

    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

/*
 * Conservative lower bound on pure single-core encap PPS: performs the real
 * bpf_xdp_adjust_head(-40) + outer IPv6 uSID header write, then resets the
 * reused buffer with bpf_xdp_adjust_head(+40) and restores ETH_P_IP.
 */
SEC("xdp")
int xdp_tr_srv6_encap(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *old_eth = data;
    if ((void *)(old_eth + 1) > data_end)
        return XDP_DROP;
    if (old_eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_DROP;
    __u8 *l3 = (__u8 *)(old_eth + 1);
    if ((void *)(l3 + 20) > data_end)
        return XDP_DROP;
    __u16 payload_len = (__u16)(data_end - (void *)l3);
    __u32 tot_len = ((__u32)l3[2] << 8) | l3[3];
    if (tot_len >= 20 && tot_len <= payload_len)
        payload_len = (__u16)tot_len;
    __u32 s = ((__u32)l3[12] << 24) | ((__u32)l3[13] << 16) | ((__u32)l3[14] << 8) | l3[15];
    __u32 d = ((__u32)l3[16] << 24) | ((__u32)l3[17] << 16) | ((__u32)l3[18] << 8) | l3[19];
    __u32 inner_hash = (s ^ (d * 2654435761u)) & 0x000fffffu;

    if (bpf_xdp_adjust_head(ctx, -40) != 0)
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct ipv6hdr *outer = (void *)(eth + 1);
    if ((void *)(outer + 1) > data_end)
        return XDP_DROP;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    if (cfg) {
        apply_macs(eth, cfg);
        __builtin_memcpy(&outer->saddr, cfg->outer_src, 16);
        __builtin_memcpy(&outer->daddr, cfg->outer_dst, 16);
    }
    eth->h_proto = bpf_htons(ETH_P_IPV6);
    outer->version = 6;
    outer->priority = 0;
    outer->flow_lbl[0] = (__u8)((inner_hash >> 16) & 0x0f);
    outer->flow_lbl[1] = (__u8)((inner_hash >> 8) & 0xff);
    outer->flow_lbl[2] = (__u8)(inner_hash & 0xff);
    outer->payload_len = bpf_htons(payload_len);
    outer->nexthdr = 4; /* IPv4-in-IPv6 */
    outer->hop_limit = 64;

    bump_stat(1);

    /* Restore reused BPF_PROG_TEST_RUN frame to a valid 64 B IPv4 packet. */
    if (bpf_xdp_adjust_head(ctx, 40) != 0)
        return XDP_DROP;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    eth->h_proto = bpf_htons(ETH_P_IP);

    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

SEC("xdp")
int xdp_tr_srv6_end(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IPV6))
        return XDP_PASS;

    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
        return XDP_DROP;
    if (ip6->hop_limit <= 1)
        return XDP_DROP;

    /* Real 6-word 16-bit left-shift with cyclic tail write to preserve locator across repeats. */
    if (ip6->daddr.in6_u.u6_addr16[0] == bpf_htons(0xfd7e) &&
        ip6->daddr.in6_u.u6_addr16[1] == bpf_htons(0x7e00)) {
        __u16 w2 = ip6->daddr.in6_u.u6_addr16[2];
        ip6->daddr.in6_u.u6_addr16[2] = ip6->daddr.in6_u.u6_addr16[3];
        ip6->daddr.in6_u.u6_addr16[3] = ip6->daddr.in6_u.u6_addr16[4];
        ip6->daddr.in6_u.u6_addr16[4] = ip6->daddr.in6_u.u6_addr16[5];
        ip6->daddr.in6_u.u6_addr16[5] = ip6->daddr.in6_u.u6_addr16[6];
        ip6->daddr.in6_u.u6_addr16[6] = ip6->daddr.in6_u.u6_addr16[7];
        ip6->daddr.in6_u.u6_addr16[7] = w2;
    }
    ip6->hop_limit -= 1;
    if (ip6->hop_limit <= 2)
        ip6->hop_limit = 64;

    __u32 k0 = 0;
    struct xdp_cfg *cfg = bpf_map_lookup_elem(&xdp_bench_cfg, &k0);
    apply_macs(eth, cfg);
    bump_stat(2);

    return bpf_redirect_map(&tx_port, 0, XDP_DROP);
}

char _license[] SEC("license") = "MIT";
