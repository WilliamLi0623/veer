// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room optional UDP obfuscation prototype (strictly isolated veth test ONLY).
// Never attach to physical host NICs or production WireGuard ports (51904, 51911-51931).
//
// XOR-masks the first 4 bytes of IPv4 UDP payloads matching the configured port
// (default 51999) using the 32-bit key in obfs_cfg_map[1], recomputing the UDP checksum
// when non-zero. Symmetric on egress and ingress.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define DEFAULT_OBFS_PORT 51999
#define DEFAULT_OBFS_KEY  0x5a3c9e17u

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} obfs_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} obfs_pkts SEC(".maps");

SEC("tc")
int te_wg_obfs_xor(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TC_ACT_OK;

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)(ip + 1) > data_end || ip->ihl < 5 || ip->protocol != IPPROTO_UDP)
        return TC_ACT_OK;

    __u32 l4_off = sizeof(*eth) + (__u32)ip->ihl * 4;
    struct udphdr *udp = data + l4_off;
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_OK;

    __u32 k0 = 0, k1 = 1;
    __u32 *cfg_port = bpf_map_lookup_elem(&obfs_cfg_map, &k0);
    __u32 *cfg_key = bpf_map_lookup_elem(&obfs_cfg_map, &k1);
    __u16 port = (cfg_port && *cfg_port > 0 && *cfg_port <= 65535)
                     ? (__u16)(*cfg_port)
                     : DEFAULT_OBFS_PORT;
    __u32 key = (cfg_key && *cfg_key != 0) ? *cfg_key : DEFAULT_OBFS_KEY;

    __u16 sport = bpf_ntohs(udp->source);
    __u16 dport = bpf_ntohs(udp->dest);
    if (sport != port && dport != port)
        return TC_ACT_OK;

    __u32 payload_off = l4_off + sizeof(*udp);
    if (payload_off + 4 > skb->len)
        return TC_ACT_OK;

    __u32 word = 0;
    if (bpf_skb_load_bytes(skb, payload_off, &word, sizeof(word)) != 0)
        return TC_ACT_OK;

    __u32 new_word = word ^ key;
    if (udp->check != 0) {
        __u32 csum_off = l4_off + __builtin_offsetof(struct udphdr, check);
        bpf_l4_csum_replace(skb, csum_off, word, new_word, sizeof(word) | BPF_F_PSEUDO_HDR);
    }
    if (bpf_skb_store_bytes(skb, payload_off, &new_word, sizeof(new_word), 0) != 0)
        return TC_ACT_OK;

    __u64 *cnt = bpf_map_lookup_elem(&obfs_pkts, &k0);
    if (cnt)
        *cnt += 1;

    return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual MIT/GPL";
