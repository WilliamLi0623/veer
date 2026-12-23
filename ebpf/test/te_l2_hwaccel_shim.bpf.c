// SPDX-License-Identifier: MIT OR Apache-2.0
// Test-only: recreates the hardware-accelerated outer VLAN tag for BPF_PROG_TEST_RUN.
//
// On real ingress the outer 802.1Q/802.1ad tag is already in `skb->vlan_present` when TCX runs.
// TEST_RUN leaves it inline and `ctx_in` cannot set it, so this program pushes the tag named in
// `skb->cb` and tail-calls the unmodified production program. Never packaged.
//
//   cb[0] = TPID (0x8100 or 0x88a8), cb[1] = TCI, both host byte order.

#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* Not a TC_ACT_* value the production program returns: a broken harness must not pass as a drop. */
#define SHIM_FAILED 255

/* Slot 0 holds the program under test. Load with `pinmaps`: an unpinned PROG_ARRAY is flushed. */
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} te_l2_shim_jmp SEC(".maps");

SEC("tcx/ingress")
int te_l2_hwaccel(struct __sk_buff *skb) {
    __u16 tpid = (__u16)skb->cb[0];
    __u16 tci = (__u16)skb->cb[1];
    if (bpf_skb_vlan_push(skb, bpf_htons(tpid), tci) < 0) {
        return SHIM_FAILED;
    }
    bpf_tail_call(skb, &te_l2_shim_jmp, 0);
    return SHIM_FAILED;
}

char _license[] SEC("license") = "MIT";
