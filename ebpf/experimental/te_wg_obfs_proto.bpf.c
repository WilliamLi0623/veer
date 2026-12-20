// SPDX-License-Identifier: MIT OR Apache-2.0
// EXPERIMENTAL ARCHIVE ONLY (not shipped in default Veer packages or roadmap).
//
// Strictly isolated veth prototype: never attach to physical host NICs or production
// WireGuard ports. A 4-byte static XOR mask is NOT a cryptographic obfuscator (the
// first 4 bytes of WireGuard headers are deterministic per message type), and IPv4-only
// TC hooks interact with UDP GRO forwarding on physical NICs.
//
// Fail-closed: if obfs_cfg_map[0] (port) or obfs_cfg_map[1] (32-bit key) is zero/unset,
// packets pass through untouched.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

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
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) != 0)
        return TC_ACT_OK;
    if (bpf_ntohs(eth.h_proto) != ETH_P_IP)
        return TC_ACT_OK;

    struct iphdr ip;
    if (bpf_skb_load_bytes(skb, sizeof(eth), &ip, sizeof(ip)) != 0)
        return TC_ACT_OK;
    if (ip.ihl < 5 || ip.protocol != IPPROTO_UDP)
        return TC_ACT_OK;
    // Skip IP fragments (MF bit 0x2000 or non-zero fragment offset 0x1FFF; DF 0x4000 allowed).
    if ((ip.frag_off & bpf_htons(0x3FFF)) != 0)
        return TC_ACT_OK;

    __u32 k0 = 0, k1 = 1;
    __u32 *cfg_port = bpf_map_lookup_elem(&obfs_cfg_map, &k0);
    __u32 *cfg_key = bpf_map_lookup_elem(&obfs_cfg_map, &k1);
    // Fail-closed: require explicit non-zero port and key before mutating any packet.
    if (!cfg_port || *cfg_port == 0 || *cfg_port > 65535 || !cfg_key || *cfg_key == 0)
        return TC_ACT_OK;
    __u16 port = (__u16)(*cfg_port);
    __u32 key = *cfg_key;

    // Load UDP header via bpf_skb_load_bytes to avoid variable-ihl packet pointer arithmetic.
    __u32 l4_off = sizeof(eth) + (__u32)ip.ihl * 4;
    struct udphdr udp;
    if (bpf_skb_load_bytes(skb, l4_off, &udp, sizeof(udp)) != 0)
        return TC_ACT_OK;

    __u16 sport = bpf_ntohs(udp.source);
    __u16 dport = bpf_ntohs(udp.dest);
    if (sport != port && dport != port)
        return TC_ACT_OK;

    __u32 payload_off = l4_off + sizeof(udp);
    if (payload_off + sizeof(__u32) > skb->len)
        return TC_ACT_OK;

    __u32 word = 0;
    if (bpf_skb_load_bytes(skb, payload_off, &word, sizeof(word)) != 0)
        return TC_ACT_OK;

    __u32 new_word = word ^ key;
    // Store mutated payload first (with BPF_F_RECOMPUTE_CSUM for CHECKSUM_COMPLETE),
    // then update non-zero UDP checksum WITHOUT BPF_F_PSEUDO_HDR (payload diff, not pseudo-hdr).
    if (bpf_skb_store_bytes(skb, payload_off, &new_word, sizeof(new_word), BPF_F_RECOMPUTE_CSUM) != 0)
        return TC_ACT_OK;
    if (udp.check != 0) {
        __u32 csum_off = l4_off + __builtin_offsetof(struct udphdr, check);
        bpf_l4_csum_replace(skb, csum_off, word, new_word, sizeof(word));
    }

    __u64 *cnt = bpf_map_lookup_elem(&obfs_pkts, &k0);
    if (cnt)
        *cnt += 1;

    return TC_ACT_OK;
}

char _license[] SEC("license") = "MIT";
