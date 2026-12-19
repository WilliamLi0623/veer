// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room experimental End.BPF SID program for sr-asymmetric-te Stage 3.
//
// Loaded via iproute2:
//   ip -n srv6-lab -6 route add fd7e:7e0f:<id>::b0f0 \
//       encap seg6local action End.BPF endpoint object te_end_bpf.bpf.o \
//       section lwt_seg6local count dev sr0
//
// Hardening rule: NEVER calls bpf_skb_pull_data() (disabled in 2026 kernel 7.0+ patches).
// Uses bpf_lwt_seg6_action(SEG6_LOCAL_ACTION_END_T, table=254) because Linux's
// bpf_lwt_seg6_action helper supports END_X/END_T/END_B6/END_B6_ENCAP/END_DT6 (not
// plain END). Returns BPF_DROP on error so malformed SL==0 packets cannot loop.

#include <linux/bpf.h>
#include <linux/ipv6.h>
#include <linux/seg6_local.h>
#include <bpf/bpf_helpers.h>

struct end_stat {
    __u64 packets;
    __u64 bytes;
    __u64 last_hoplimit;
};

/* Pinned under /sys/fs/bpf/tc/globals/ or iproute2 map pin path. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, struct end_stat);
} end_bpf_stats SEC(".maps");

SEC("lwt_seg6local")
int te_end_bpf_prog(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ipv6hdr *ip6 = data;
    if ((void *)(ip6 + 1) > data_end)
        return BPF_DROP;

    __u8 hl = ip6->hop_limit;
    __u32 pkt_len = skb->len;

    /* SEG6_LOCAL_ACTION_END is rejected by kernel bpf_lwt_seg6_action(); use END_T (table=254/main).
     * Return BPF_REDIRECT on success so Linux input_action_end_bpf preserves the helper's
     * routing decision instead of discarding it with a redundant default lookup (Mythos M8). */
    __u32 tbl = 254;
    int rc = bpf_lwt_seg6_action(skb, SEG6_LOCAL_ACTION_END_T, &tbl, sizeof(tbl));
    if (rc != 0) {
        __u32 k_err = 1;
        struct end_stat *est = bpf_map_lookup_elem(&end_bpf_stats, &k_err);
        if (est) {
            est->packets += 1;
            est->bytes += pkt_len;
            est->last_hoplimit = hl;
        }
        return BPF_DROP;
    }

    __u32 k_ok = 0;
    struct end_stat *st = bpf_map_lookup_elem(&end_bpf_stats, &k_ok);
    if (st) {
        st->packets += 1;
        st->bytes += pkt_len;
        st->last_hoplimit = hl;
    }
    return BPF_REDIRECT;
}

char _license[] SEC("license") = "Dual MIT/GPL";
