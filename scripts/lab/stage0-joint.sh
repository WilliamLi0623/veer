#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Joint Stage 0 kernel verification harness (v0.6.0 PR 8b / F5): S0-1..S0-9.
#
# Runs strictly inside ephemeral `srv6-lab-l2-*` namespaces using unassigned
# route protocol 199. Host root netns routes, rules, nftables ruleset, and
# `net.netfilter.nf_hooks_lwtunnel` are snapshotted before and after and MUST
# be byte-for-byte identical.
#
# Usage:
#   sudo ./scripts/lab/stage0-joint.sh --out /tmp/stage0-out --host-tag dual-xeon-k7.0
#   sudo ./scripts/lab/stage0-joint.sh --compile-bpf-only /tmp/stage0_l2_encap.bpf.o
#   sudo ./scripts/lab/stage0-joint.sh --bpf-obj /tmp/stage0_l2_encap.bpf.o --out /tmp/stage0-out --host-tag cloud-x86-k6.12
set -euo pipefail

OUT_DIR=""
HOST_TAG=""
BPF_OBJ_IN=""
COMPILE_BPF_ONLY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --host-tag) HOST_TAG="$2"; shift 2 ;;
    --bpf-obj) BPF_OBJ_IN="$2"; shift 2 ;;
    --compile-bpf-only) COMPILE_BPF_ONLY="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

WORK_DIR="$(mktemp -d /tmp/veer-stage0.XXXXXX)"
chmod 700 "$WORK_DIR"

write_bpf_source() {
  local dst="$1"
  cat > "$dst" <<'EOF'
// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal Stage 0 TCX ingress probe validating S0-2 (bpf_skb_change_head +
// constant-length bpf_skb_store_bytes 54/78/94 B), S0-3 (GSO/GRO), and S0-4
// (in-program max_frame drop).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct s0_cfg {
    __u32 target_ifindex;
    __u32 redirect_flags; /* 0 = egress, BPF_F_INGRESS = ingress */
    __u16 max_frame;
    __u8  n_segs;         /* 1 -> 54B, 2 -> 78B, 3 -> 94B */
    __u8  pad;
    __u8  dst_mac[6];
    __u8  src_mac[6];
    __u8  src6[16];
    __u8  segs[3][16];    /* segs[0] = DA (first container), segs[1..n-1] in SRH */
};

struct s0_stats {
    __u64 passed;
    __u64 dropped_max_frame;
    __u64 gso_pkts;
    __u64 encap_err;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct s0_cfg);
} s0_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct s0_stats);
} s0_stats_map SEC(".maps");

struct srh_hdr_1 {
    __u8 nexthdr;
    __u8 hdrlen;
    __u8 type;
    __u8 segments_left;
    __u8 first_segment;
    __u8 flags;
    __u16 tag;
    __u8 seg0[16];
} __attribute__((packed));

struct srh_hdr_2 {
    __u8 nexthdr;
    __u8 hdrlen;
    __u8 type;
    __u8 segments_left;
    __u8 first_segment;
    __u8 flags;
    __u16 tag;
    __u8 seg0[16];
    __u8 seg1[16];
} __attribute__((packed));

struct outer_54 {
    struct ethhdr eth;
    struct ipv6hdr ip6;
} __attribute__((packed));

struct outer_78 {
    struct ethhdr eth;
    struct ipv6hdr ip6;
    struct srh_hdr_1 srh;
} __attribute__((packed));

struct outer_94 {
    struct ethhdr eth;
    struct ipv6hdr ip6;
    struct srh_hdr_2 srh;
} __attribute__((packed));

static __always_inline void fill_eth_ip6(
    struct ethhdr *eth,
    void *ip6_dst,
    const struct s0_cfg *cfg,
    __u16 payload_len,
    __u8 nexthdr
) {
    struct ipv6hdr ip6 = {};
    __builtin_memcpy(eth->h_dest, cfg->dst_mac, 6);
    __builtin_memcpy(eth->h_source, cfg->src_mac, 6);
    eth->h_proto = bpf_htons(ETH_P_IPV6);
    ip6.version = 6;
    ip6.payload_len = bpf_htons(payload_len);
    ip6.nexthdr = nexthdr;
    ip6.hop_limit = 64;
    __builtin_memcpy(&ip6.saddr, cfg->src6, 16);
    __builtin_memcpy(&ip6.daddr, cfg->segs[0], 16);
    __builtin_memcpy(ip6_dst, &ip6, sizeof(ip6));
}

SEC("tcx/ingress")
int s0_l2_encap(struct __sk_buff *skb) {
    __u32 k0 = 0;
    struct s0_cfg *cfg = bpf_map_lookup_elem(&s0_cfg_map, &k0);
    struct s0_stats *st = bpf_map_lookup_elem(&s0_stats_map, &k0);
    if (!cfg || !st || cfg->target_ifindex == 0)
        return TC_ACT_OK;

    __u32 frame_len = skb->len;
    /* For GSO super-packets, gso_size carries the per-segment payload MSS;
       avoid falsely dropping segmented TCP super-packets on aggregate len. */
    if (skb->gso_segs > 1 && skb->gso_size > 0) {
        __sync_fetch_and_add(&st->gso_pkts, 1);
        __u32 est_seg_frame = skb->gso_size + 66; /* Eth14 + IP20 + TCP32 conservative */
        if (cfg->max_frame > 0 && est_seg_frame > cfg->max_frame) {
            __sync_fetch_and_add(&st->dropped_max_frame, 1);
            return TC_ACT_SHOT;
        }
    } else if (cfg->max_frame > 0 && frame_len > cfg->max_frame) {
        __sync_fetch_and_add(&st->dropped_max_frame, 1);
        return TC_ACT_SHOT;
    }

    if (cfg->n_segs <= 1) {
        if (bpf_skb_change_head(skb, 54, 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
        struct outer_54 hdr = {};
        fill_eth_ip6(&hdr.eth, &hdr.ip6, cfg, (__u16)frame_len, 143); /* IPPROTO_ETHERNET */
        if (bpf_skb_store_bytes(skb, 0, &hdr, sizeof(hdr), 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
    } else if (cfg->n_segs == 2) {
        if (bpf_skb_change_head(skb, 78, 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
        struct outer_78 hdr = {};
        fill_eth_ip6(&hdr.eth, &hdr.ip6, cfg, (__u16)(frame_len + 24), 43); /* IPPROTO_ROUTING */
        hdr.srh.nexthdr = 143; /* IPPROTO_ETHERNET */
        hdr.srh.hdrlen = 2;    /* (2+1)*8 = 24 B */
        hdr.srh.type = 4;      /* SRH */
        hdr.srh.segments_left = 1;
        hdr.srh.first_segment = 0; /* Reduced SRH (encap.red): segs[0] in DA, segs[1] at srh.seg0 */
        __builtin_memcpy(hdr.srh.seg0, cfg->segs[1], 16);
        if (bpf_skb_store_bytes(skb, 0, &hdr, sizeof(hdr), 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
    } else {
        if (bpf_skb_change_head(skb, 94, 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
        struct outer_94 hdr = {};
        fill_eth_ip6(&hdr.eth, &hdr.ip6, cfg, (__u16)(frame_len + 40), 43);
        hdr.srh.nexthdr = 143;
        hdr.srh.hdrlen = 4;    /* (4+1)*8 = 40 B */
        hdr.srh.type = 4;
        hdr.srh.segments_left = 2;
        hdr.srh.first_segment = 1; /* Reduced SRH: segs[0] in DA; SRH holds [segs[2], segs[1]] */
        __builtin_memcpy(hdr.srh.seg0, cfg->segs[2], 16);
        __builtin_memcpy(hdr.srh.seg1, cfg->segs[1], 16);
        if (bpf_skb_store_bytes(skb, 0, &hdr, sizeof(hdr), 0) < 0) {
            __sync_fetch_and_add(&st->encap_err, 1);
            return TC_ACT_SHOT;
        }
    }

    __sync_fetch_and_add(&st->passed, 1);
    return bpf_redirect(cfg->target_ifindex, cfg->redirect_flags);
}

char _license[] SEC("license") = "MIT";
EOF
}

compile_bpf() {
  local src="$1"
  local out="$2"
  local arch
  arch="$(uname -m)"
  local tarch
  case "$arch" in
    x86_64) tarch="x86" ;;
    aarch64) tarch="arm64" ;;
    *) echo "Unsupported arch: $arch" >&2; exit 1 ;;
  esac
  clang -O2 -g -Wall -Werror -target bpf \
    -D__TARGET_ARCH_"$tarch" \
    -I/usr/include/"$arch"-linux-gnu \
    -c "$src" -o "$out"
}

if [[ -n "$COMPILE_BPF_ONLY" ]]; then
  write_bpf_source "${WORK_DIR}/stage0_l2_encap.bpf.c"
  compile_bpf "${WORK_DIR}/stage0_l2_encap.bpf.c" "$COMPILE_BPF_ONLY"
  rm -rf "$WORK_DIR"
  echo "Compiled Stage 0 BPF object: $COMPILE_BPF_ONLY"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

for tool in ip bpftool nsenter python3 ping sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: missing required command '$tool'" >&2
    exit 1
  fi
done

KREL="$(uname -r)"
KMAJ_MIN="$(echo "$KREL" | awk -F. '{print $1"."$2}')"
HOST_TAG="${HOST_TAG:-linux-k${KMAJ_MIN}}"
OUT_DIR="${OUT_DIR:-${WORK_DIR}/out}"
mkdir -p "$OUT_DIR"

BPF_OBJ="${WORK_DIR}/stage0_l2_encap.bpf.o"
if [[ -n "$BPF_OBJ_IN" ]]; then
  cp "$BPF_OBJ_IN" "$BPF_OBJ"
else
  if ! command -v clang >/dev/null 2>&1; then
    echo "ERROR: clang not found and --bpf-obj not provided" >&2
    exit 1
  fi
  write_bpf_source "${WORK_DIR}/stage0_l2_encap.bpf.c"
  compile_bpf "${WORK_DIR}/stage0_l2_encap.bpf.c" "$BPF_OBJ"
fi

ALL_NS=(
  srv6-lab-l2-ce1
  srv6-lab-l2-pe1
  srv6-lab-l2-p1
  srv6-lab-l2-p2
  srv6-lab-l2-pe2
  srv6-lab-l2-ce2
  srv6-lab-l2-rba
  srv6-lab-l2-rbb
  srv6-lab-l2-s9a
  srv6-lab-l2-s9b
)
PIN_BASE="/sys/fs/bpf/veer_stage0_$$"

cleanup_all() {
  set +e
  for ns in "${ALL_NS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$PIN_BASE" 2>/dev/null || true
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup_all EXIT

snapshot_root_netns() {
  local out="$1"
  {
    echo "=== ip route ==="
    ip -4 route show table all | sort
    echo "=== ip -6 route ==="
    ip -6 route show table all | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== ip rule ==="
    ip rule show
    echo "=== ip -6 rule ==="
    ip -6 rule show
    echo "=== nft ruleset (stateless) ==="
    nft -s list ruleset 2>/dev/null || true
    echo "=== nf_hooks_lwtunnel ==="
    sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo missing
  } > "$out"
}

# Preload modules BEFORE root snapshot (module load does not mutate routes/rules).
for m in vrf ip_gre ip6_gre vxlan l2tp_netlink l2tp_ip l2tp_eth; do
  modprobe "$m" 2>/dev/null || true
done
snapshot_root_netns "${WORK_DIR}/root-before.txt"

RESULTS_JSONL="${WORK_DIR}/results.jsonl"
: > "$RESULTS_JSONL"

record_case() {
  local cid="$1"
  local status="$2"
  local detail_json="$3"
  python3 - "$cid" "$status" "$detail_json" >> "$RESULTS_JSONL" <<'PY'
import json, sys
cid, status, dj = sys.argv[1], sys.argv[2], sys.argv[3]
obj = {"id": cid, "status": status, "metrics": json.loads(dj)}
print(json.dumps(obj, sort_keys=True))
PY
  echo "[${status}] ${cid}: ${detail_json}"
}

reset_ns() {
  for ns in "$@"; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    ip -n "$ns" link set lo up
    ip netns exec "$ns" sysctl -qw \
      net.ipv6.conf.all.forwarding=1 \
      net.ipv6.conf.all.seg6_enabled=1 \
      net.ipv6.conf.default.seg6_enabled=1 \
      net.ipv4.ip_forward=1 \
      net.ipv4.conf.all.rp_filter=0 \
      net.ipv4.conf.default.rp_filter=0
  done
}

# Helper: configure a 4-node SRv6 uSID chain: CE1 -- PE1 -- P1 -- PE2 -- CE2
# Node IDs: PE1=1, P1=3, PE2=2. Locator block: fd7e:7e00::/32.
setup_l2_chain() {
  local mtu="${1:-1500}"
  reset_ns srv6-lab-l2-ce1 srv6-lab-l2-pe1 srv6-lab-l2-p1 srv6-lab-l2-pe2 srv6-lab-l2-ce2

  for ns in srv6-lab-l2-pe1 srv6-lab-l2-p1 srv6-lab-l2-pe2; do
    ip -n "$ns" link add sr0 type dummy
    ip -n "$ns" link set sr0 mtu "$mtu" up
  done

  # Links: ce1 <-> pe1 <-> p1 <-> pe2 <-> ce2
  ip -n srv6-lab-l2-ce1 link add ac0 type veth peer name ac1 netns srv6-lab-l2-pe1
  ip -n srv6-lab-l2-pe1 link add u-pe1-p1 type veth peer name u-p1-pe1 netns srv6-lab-l2-p1
  ip -n srv6-lab-l2-p1  link add u-p1-pe2 type veth peer name u-pe2-p1 netns srv6-lab-l2-pe2
  ip -n srv6-lab-l2-pe2 link add ac2 type veth peer name ac0 netns srv6-lab-l2-ce2

  ip -n srv6-lab-l2-ce1 link set ac0 mtu 1500 up
  ip -n srv6-lab-l2-pe1 link set ac1 mtu 1500 up
  ip -n srv6-lab-l2-pe1 link set u-pe1-p1 mtu "$mtu" up
  ip -n srv6-lab-l2-p1  link set u-p1-pe1 mtu "$mtu" up
  ip -n srv6-lab-l2-p1  link set u-p1-pe2 mtu "$mtu" up
  ip -n srv6-lab-l2-pe2 link set u-pe2-p1 mtu "$mtu" up
  ip -n srv6-lab-l2-pe2 link set ac2 mtu 1500 up
  ip -n srv6-lab-l2-ce2 link set ac0 mtu 1500 up

  # Customer L2 subnet on CE1 / CE2 (static ARP avoids needing broadcast flooding)
  local mac1 mac2
  mac1="$(ip -n srv6-lab-l2-ce1 link show ac0 | awk '/link\/ether/{print $2}')"
  mac2="$(ip -n srv6-lab-l2-ce2 link show ac0 | awk '/link\/ether/{print $2}')"
  ip -n srv6-lab-l2-ce1 addr add 10.200.0.1/24 dev ac0
  ip -n srv6-lab-l2-ce2 addr add 10.200.0.2/24 dev ac0
  ip -n srv6-lab-l2-ce1 neigh replace 10.200.0.2 lladdr "$mac2" dev ac0 nud permanent
  ip -n srv6-lab-l2-ce2 neigh replace 10.200.0.1 lladdr "$mac1" dev ac0 nud permanent

  # Underlay IPv6 point-to-point links
  ip -n srv6-lab-l2-pe1 -6 addr add fd7e:99:13::1/64 nodad dev u-pe1-p1
  ip -n srv6-lab-l2-p1  -6 addr add fd7e:99:13::2/64 nodad dev u-p1-pe1
  ip -n srv6-lab-l2-p1  -6 addr add fd7e:99:32::1/64 nodad dev u-p1-pe2
  ip -n srv6-lab-l2-pe2 -6 addr add fd7e:99:32::2/64 nodad dev u-pe2-p1

  # SRv6 tunsrc and NEXT-C-SID End locators
  ip -n srv6-lab-l2-pe1 -6 addr add fd7e:7e00:1::1/128 nodad dev sr0
  ip -n srv6-lab-l2-p1  -6 addr add fd7e:7e00:3::1/128 nodad dev sr0
  ip -n srv6-lab-l2-pe2 -6 addr add fd7e:7e00:2::1/128 nodad dev sr0
  ip -n srv6-lab-l2-pe1 sr tunsrc set fd7e:7e00:1::1
  ip -n srv6-lab-l2-p1  sr tunsrc set fd7e:7e00:3::1
  ip -n srv6-lab-l2-pe2 sr tunsrc set fd7e:7e00:2::1

  ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:1::/48 proto 199 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e00:3::/48 proto 199 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:2::/48 proto 199 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0

  # Underlay reachability for /48 locators
  ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:3::/48 proto 199 via fd7e:99:13::2 dev u-pe1-p1
  ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:2::/48 proto 199 via fd7e:99:13::2 dev u-pe1-p1
  ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e00:1::/48 proto 199 via fd7e:99:13::1 dev u-p1-pe1
  ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e00:2::/48 proto 199 via fd7e:99:32::2 dev u-p1-pe2
  ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:3::/48 proto 199 via fd7e:99:32::1 dev u-pe2-p1
  ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:1::/48 proto 199 via fd7e:99:32::1 dev u-pe2-p1

  # End.DX2 SIDs in the reserved 0xF800..=0xFEFF L2 partition
  ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:2:f801::/64 proto 199 encap seg6local action End.DX2 oif ac2 dev sr0
  ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:1:f801::/64 proto 199 encap seg6local action End.DX2 oif ac1 dev sr0
}

# Helper: update BPF s0_cfg_map on a namespace via bpftool map update
bpf_update_cfg() {
  local ns="$1"
  local pin_dir="$2"
  local target_ifindex="$3"
  local redir_flags="$4"
  local max_frame="$5"
  local n_segs="$6"
  local dst_mac="$7"
  local src_mac="$8"
  local src6="$9"
  local seg0="${10}"
  local seg1="${11:-::}"
  local seg2="${12:-::}"

  local hex_bytes
  hex_bytes="$(python3 - "$target_ifindex" "$redir_flags" "$max_frame" "$n_segs" "$dst_mac" "$src_mac" "$src6" "$seg0" "$seg1" "$seg2" <<'PY'
import ipaddress, struct, sys
ifidx = int(sys.argv[1])
rflags = int(sys.argv[2])
maxf = int(sys.argv[3])
nsegs = int(sys.argv[4])
dmac = bytes.fromhex(sys.argv[5].replace(":", ""))
smac = bytes.fromhex(sys.argv[6].replace(":", ""))
s6 = ipaddress.IPv6Address(sys.argv[7]).packed
g0 = ipaddress.IPv6Address(sys.argv[8]).packed
g1 = ipaddress.IPv6Address(sys.argv[9]).packed
g2 = ipaddress.IPv6Address(sys.argv[10]).packed
blob = struct.pack("<IIHBB", ifidx, rflags, maxf, nsegs, 0) + dmac + smac + s6 + g0 + g1 + g2
assert len(blob) == 88, len(blob)
print(" ".join(f"0x{b:02x}" for b in blob))
PY
)"
  # shellcheck disable=SC2086
  nsenter --net="/run/netns/${ns}" bpftool map update pinned "${pin_dir}/s0_cfg_map" \
    key 0x00 0x00 0x00 0x00 value $hex_bytes
}

bpf_reset_stats() {
  local ns="$1"
  local pin_dir="$2"
  nsenter --net="/run/netns/${ns}" bpftool map update pinned "${pin_dir}/s0_stats_map" \
    key 0x00 0x00 0x00 0x00 value \
    0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 \
    0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 \
    0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 \
    0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00
}

bpf_read_stats() {
  local ns="$1"
  local pin_dir="$2"
  nsenter --net="/run/netns/${ns}" bpftool -j map lookup pinned "${pin_dir}/s0_stats_map" \
    key 0x00 0x00 0x00 0x00 | python3 -c '
import json, struct, sys
d = json.load(sys.stdin)
raw = bytes(int(x, 16) for x in d["value"])
p, dr, gso, err = struct.unpack("<QQQQ", raw[:32])
print(json.dumps({"passed": p, "dropped_max_frame": dr, "gso_pkts": gso, "encap_err": err}))
'
}

attach_s0_tcx() {
  local ns="$1"
  local dev="$2"
  local pin_dir="$3"
  rm -rf "$pin_dir"
  mkdir -p "$pin_dir"
  nsenter --net="/run/netns/${ns}" bpftool prog loadall "$BPF_OBJ" "$pin_dir" pinmaps "$pin_dir"
  nsenter --net="/run/netns/${ns}" bpftool net attach tcx_ingress pinned "${pin_dir}/s0_l2_encap" dev "$dev"
}

# ===========================================================================
# S0-1 & S0-2 & S0-3 & S0-4: Route C baseline (End.DX2, TCX 54/78/94 B, GSO/GRO, max_frame)
# ===========================================================================
setup_l2_chain 1600

# Attach TCX ingress L2 encap on BOTH PE1(ac1) and PE2(ac2), redirecting into sr0 ingress (BPF_F_INGRESS=1)
# Wait: test redirecting to u-pe1-p1 egress (flags=0) AND sr0 ingress (BPF_F_INGRESS=1).
PE1_SR0_IDX="$(ip -n srv6-lab-l2-pe1 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE2_SR0_IDX="$(ip -n srv6-lab-l2-pe2 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE1_SR0_MAC="$(ip -n srv6-lab-l2-pe1 link show sr0 | awk '/link\/ether/{print $2}')"
PE2_SR0_MAC="$(ip -n srv6-lab-l2-pe2 link show sr0 | awk '/link\/ether/{print $2}')"

PIN1="${PIN_BASE}/pe1"
PIN2="${PIN_BASE}/pe2"
attach_s0_tcx srv6-lab-l2-pe1 ac1 "$PIN1"
attach_s0_tcx srv6-lab-l2-pe2 ac2 "$PIN2"

# S0-1: 1-container uSID (54 B) PE1 -> P1(End next-csid) -> PE2(End.DX2) -> CE2 and reverse!
bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1500 1 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3:2:f801::"
bpf_update_cfg srv6-lab-l2-pe2 "$PIN2" "$PE2_SR0_IDX" 1 1500 1 "$PE2_SR0_MAC" "$PE2_SR0_MAC" \
  "fd7e:7e00:2::1" "fd7e:7e00:3:1:f801::"
# Warm up underlay IPv6 neighbor discovery on veth hops before counting S0-1 pings
ip netns exec srv6-lab-l2-pe1 ping -6 -c 1 -W 1 fd7e:99:13::2 >/dev/null 2>&1 || true
ip netns exec srv6-lab-l2-p1  ping -6 -c 1 -W 1 fd7e:99:32::2 >/dev/null 2>&1 || true
bpf_reset_stats srv6-lab-l2-pe1 "$PIN1"
bpf_reset_stats srv6-lab-l2-pe2 "$PIN2"

s01_ok=0
if ip netns exec srv6-lab-l2-ce1 ping -c 4 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s01_ok=1
fi
st1="$(bpf_read_stats srv6-lab-l2-pe1 "$PIN1")"
st2="$(bpf_read_stats srv6-lab-l2-pe2 "$PIN2")"
if [[ "$s01_ok" -eq 1 ]]; then
  record_case "S0-1" "PASS" "{\"ping_ok\":true,\"pe1_stats\":${st1},\"pe2_stats\":${st2}}"
else
  record_case "S0-1" "FAIL" "{\"ping_ok\":false,\"pe1_stats\":${st1},\"pe2_stats\":${st2}}"
fi

# S0-2: Verify ALL THREE constant-length TCX encap branches (54 B / 1-seg, 78 B / 2-seg, 94 B / 3-seg)
# For 2-seg: seg0=fd7e:7e00:3:: (P1), seg1=fd7e:7e00:2:f801:: (PE2 End.DX2).
# For 3-seg: seg0=fd7e:7e00:3:: (P1), seg1=fd7e:7e00:2:: (PE2 End next-csid), seg2=fd7e:7e00:2:f801:: (PE2 End.DX2).
s02_54="$s01_ok"

bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1500 2 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3::" "fd7e:7e00:2:f801::"
bpf_reset_stats srv6-lab-l2-pe1 "$PIN1"
s02_78=0
if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s02_78=1
fi
st_78="$(bpf_read_stats srv6-lab-l2-pe1 "$PIN1")"

bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1500 3 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3::" "fd7e:7e00:2::" "fd7e:7e00:2:f801::"
bpf_reset_stats srv6-lab-l2-pe1 "$PIN1"
s02_94=0
if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s02_94=1
fi
st_94="$(bpf_read_stats srv6-lab-l2-pe1 "$PIN1")"

if [[ "$s02_54" -eq 1 && "$s02_78" -eq 1 && "$s02_94" -eq 1 ]]; then
  record_case "S0-2" "PASS" "{\"hdr_54b_ok\":true,\"hdr_78b_ok\":true,\"hdr_94b_ok\":true,\"stats_78b\":${st_78},\"stats_94b\":${st_94}}"
else
  record_case "S0-2" "FAIL" "{\"hdr_54b_ok\":$([[ $s02_54 -eq 1 ]] && echo true || echo false),\"hdr_78b_ok\":$([[ $s02_78 -eq 1 ]] && echo true || echo false),\"hdr_94b_ok\":$([[ $s02_94 -eq 1 ]] && echo true || echo false),\"stats_78b\":${st_78},\"stats_94b\":${st_94}}"
fi

# S0-3: GSO/GRO oversize TCP stream across 54 B TCX encap + End.DX2 with SHA-256 verification
bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1514 1 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3:2:f801::"
bpf_reset_stats srv6-lab-l2-pe1 "$PIN1"
# Ensure TSO/GSO/GRO are ON on CE1/PE1 veth if ethtool is available
if command -v ethtool >/dev/null 2>&1; then
  ip netns exec srv6-lab-l2-ce1 ethtool -K ac0 tso on gso on gro on 2>/dev/null || true
  ip netns exec srv6-lab-l2-pe1 ethtool -K ac1 gso on gro on 2>/dev/null || true
fi
# Lower CE1 route advmss to 1300 (fits 1380 inner MTU) while sending 256 KiB burst to exercise GSO
ip -n srv6-lab-l2-ce1 route replace 10.200.0.2/32 dev ac0 advmss 1300
ip -n srv6-lab-l2-ce2 route replace 10.200.0.1/32 dev ac0 advmss 1300
S03_HASH_OUT="${WORK_DIR}/s03_srv.txt"
ip netns exec srv6-lab-l2-ce2 python3 - "$S03_HASH_OUT" <<'PY' &
import hashlib, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(5.0)
s.bind(("10.200.0.2", 19003))
s.listen(1)
conn, _ = s.accept()
conn.settimeout(5.0)
h = hashlib.sha256()
tot = 0
while tot < 262144:
    chunk = conn.recv(65536)
    if not chunk:
        break
    h.update(chunk)
    tot += len(chunk)
conn.close()
s.close()
open(sys.argv[1], "w").write(f"{tot} {h.hexdigest()}\n")
PY
S03_PID=$!
sleep 0.2
S03_CLI="$(ip netns exec srv6-lab-l2-ce1 python3 - <<'PY'
import hashlib, socket
data = bytes((i * 37 + 13) & 0xff for i in range(262144))
s = socket.socket()
s.settimeout(5.0)
s.connect(("10.200.0.2", 19003))
s.sendall(data)
s.close()
print(f"{len(data)} {hashlib.sha256(data).hexdigest()}")
PY
)" || S03_CLI="ERR"
wait "$S03_PID" || true
S03_SRV="$(cat "$S03_HASH_OUT" 2>/dev/null || echo MISSING)"
st_gso="$(bpf_read_stats srv6-lab-l2-pe1 "$PIN1")"
if [[ "$S03_CLI" != "ERR" && "$S03_CLI" == "$S03_SRV" ]]; then
  record_case "S0-3" "PASS" "{\"bytes_transferred\":262144,\"sha256_match\":true,\"pe1_stats\":${st_gso}}"
else
  record_case "S0-3" "FAIL" "{\"sha256_match\":false,\"cli\":\"${S03_CLI}\",\"srv\":\"${S03_SRV}\",\"pe1_stats\":${st_gso}}"
fi

# S0-4: In-program max_frame drop (max_frame = 1380 B: 1300 B frame passes, 1420 B frame drops)
bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1380 1 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3:2:f801::"
bpf_reset_stats srv6-lab-l2-pe1 "$PIN1"
# 1300 B ICMP payload + 28 B IP/ICMP + 14 B Eth = 1342 B <= 1380 -> MUST PASS
s04_small=0
if ip netns exec srv6-lab-l2-ce1 ping -M do -s 1300 -c 3 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s04_small=1
fi
# 1380 B ICMP payload + 28 B IP/ICMP + 14 B Eth = 1422 B > 1380 -> MUST DROP in BPF
s04_big_dropped=0
if ! ip netns exec srv6-lab-l2-ce1 ping -M do -s 1380 -c 3 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s04_big_dropped=1
fi
st_mf="$(bpf_read_stats srv6-lab-l2-pe1 "$PIN1")"
mf_drops="$(echo "$st_mf" | python3 -c 'import json,sys; print(json.load(sys.stdin)["dropped_max_frame"])')"
if [[ "$s04_small" -eq 1 && "$s04_big_dropped" -eq 1 && "$mf_drops" -ge 3 ]]; then
  record_case "S0-4" "PASS" "{\"max_frame\":1380,\"small_1342b_pass\":true,\"oversize_1422b_dropped\":true,\"pe1_stats\":${st_mf}}"
else
  record_case "S0-4" "FAIL" "{\"max_frame\":1380,\"small_1342b_pass\":$([[ $s04_small -eq 1 ]] && echo true || echo false),\"oversize_1422b_dropped\":$([[ $s04_big_dropped -eq 1 ]] && echo true || echo false),\"pe1_stats\":${st_mf}}"
fi

# ===========================================================================
# S0-5: Route B GRETAP / L2TPv3-IP / VXLAN MTU arithmetic over SRv6 uSID (U=1420, S=40 -> L3=1380)
# ===========================================================================
reset_ns srv6-lab-l2-rba srv6-lab-l2-rbb
for ns in srv6-lab-l2-rba srv6-lab-l2-rbb; do
  ip -n "$ns" link add sr0 type dummy && ip -n "$ns" link set sr0 mtu 1500 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010 && ip -n "$ns" link set vrf-c10 up
  ip netns exec "$ns" sysctl -qw net.vrf.strict_mode=1 net.ipv4.udp_l3mdev_accept=1 net.ipv4.raw_l3mdev_accept=1
  ip -n "$ns" link add vtep0 type dummy && ip -n "$ns" link set vtep0 master vrf-c10 up
done
ip -n srv6-lab-l2-rba link add u0 type veth peer name u0 netns srv6-lab-l2-rbb
ip -n srv6-lab-l2-rba link set u0 mtu 1420 up
ip -n srv6-lab-l2-rbb link set u0 mtu 1420 up
ip -n srv6-lab-l2-rba -6 addr add fd7e:99:55::1/64 nodad dev u0
ip -n srv6-lab-l2-rbb -6 addr add fd7e:99:55::2/64 nodad dev u0
ip -n srv6-lab-l2-rba -6 addr add fd7e:7e00:1::1/128 nodad dev sr0
ip -n srv6-lab-l2-rbb -6 addr add fd7e:7e00:2::1/128 nodad dev sr0
ip -n srv6-lab-l2-rba sr tunsrc set fd7e:7e00:1::1
ip -n srv6-lab-l2-rbb sr tunsrc set fd7e:7e00:2::1
ip -n srv6-lab-l2-rba -6 route replace fd7e:7e00:2::/48 proto 199 via fd7e:99:55::2 dev u0
ip -n srv6-lab-l2-rbb -6 route replace fd7e:7e00:1::/48 proto 199 via fd7e:99:55::1 dev u0
ip -n srv6-lab-l2-rba -6 route replace fd7e:7e00:1:d010::/64 proto 199 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
ip -n srv6-lab-l2-rbb -6 route replace fd7e:7e00:2:d010::/64 proto 199 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10

# Underlay VTEP loopbacks inside vrf-c10 routed over SRv6 uSID encap.red (route_mtu = 1380 + 64 = 1444 -> inner 1380)
ip -n srv6-lab-l2-rba addr add 10.205.1.1/32 dev vtep0
ip -n srv6-lab-l2-rbb addr add 10.205.2.1/32 dev vtep0
ip -n srv6-lab-l2-rba route replace 10.205.2.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:2:d010:: mtu 1444 dev sr0
ip -n srv6-lab-l2-rbb route replace 10.205.1.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:1:d010:: mtu 1444 dev sr0
ip netns exec srv6-lab-l2-rba ping -6 -c 1 -W 1 fd7e:99:55::2 >/dev/null 2>&1 || true

# Binary-search max DF=1 ICMP payload over an L2 overlay (returns max_ipv4_packet = payload + 28)
measure_df_mtu() {
  local ns="$1"
  local dst="$2"
  local lo=1200
  local hi=1400
  while [[ "$lo" -lt "$hi" ]]; do
    local mid=$(( (lo + hi + 1) / 2 ))
    local sz=$(( mid - 28 ))
    if ip netns exec "$ns" ping -M do -s "$sz" -c 1 -W 1 "$dst" >/dev/null 2>&1; then
      lo="$mid"
    else
      hi=$(( mid - 1 ))
    fi
  done
  echo "$lo"
}

# 1) GRETAP (IPv4 20 + GRE 4 + Eth 14 = 38 B -> expected 1380 - 38 = 1342 B)
ip -n srv6-lab-l2-rba link add gt0 type gretap local 10.205.1.1 remote 10.205.2.1 ttl 64 dev vrf-c10
ip -n srv6-lab-l2-rbb link add gt0 type gretap local 10.205.2.1 remote 10.205.1.1 ttl 64 dev vrf-c10
ip -n srv6-lab-l2-rba link set gt0 mtu 1380 up && ip -n srv6-lab-l2-rba addr add 10.206.1.1/24 dev gt0
ip -n srv6-lab-l2-rbb link set gt0 mtu 1380 up && ip -n srv6-lab-l2-rbb addr add 10.206.1.2/24 dev gt0
gretap_mtu="$(measure_df_mtu srv6-lab-l2-rba 10.206.1.2)"

# 2) VXLAN (IPv4 20 + UDP 8 + VXLAN 8 + Eth 14 = 50 B -> expected 1380 - 50 = 1330 B)
ip -n srv6-lab-l2-rba link add vx0 type vxlan id 100 local 10.205.1.1 remote 10.205.2.1 dstport 4789 df set dev vrf-c10
ip -n srv6-lab-l2-rbb link add vx0 type vxlan id 100 local 10.205.2.1 remote 10.205.1.1 dstport 4789 df set dev vrf-c10
ip -n srv6-lab-l2-rba link set vx0 mtu 1380 up && ip -n srv6-lab-l2-rba addr add 10.206.2.1/24 dev vx0
ip -n srv6-lab-l2-rbb link set vx0 mtu 1380 up && ip -n srv6-lab-l2-rbb addr add 10.206.2.2/24 dev vx0
vxlan_mtu="$(measure_df_mtu srv6-lab-l2-rba 10.206.2.2)"

# 3) L2TPv3-IP (IPv4 20 + L2TPv3 session 4 + Eth 14 = 38 B -> expected 1380 - 38 = 1342 B)
# Model real Route B deployment: L2TPv3 VTEP sits in default VRF behind a veth into vrf-c10
# so End.DT4 vrftable 1010 decapsulates and forwards straight to the VTEP loopback!
ip -n srv6-lab-l2-rba link add v-l2a type veth peer name v-vrfa
ip -n srv6-lab-l2-rba link set v-l2a mtu 1500 up && ip -n srv6-lab-l2-rba link set v-vrfa master vrf-c10 mtu 1500 up
ip netns exec srv6-lab-l2-rba sysctl -qw net.ipv4.conf.v-l2a.accept_local=1 net.ipv4.conf.v-vrfa.accept_local=1
ip -n srv6-lab-l2-rba addr add 10.205.11.1/30 dev v-l2a
ip -n srv6-lab-l2-rba addr add 10.205.11.2/30 dev v-vrfa
ip -n srv6-lab-l2-rba route replace 10.205.12.1/32 via 10.205.11.2 dev v-l2a
ip -n srv6-lab-l2-rba route replace 10.205.12.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:2:d010:: mtu 1444 dev sr0

ip -n srv6-lab-l2-rbb link add v-l2b type veth peer name v-vrfb
ip -n srv6-lab-l2-rbb link set v-l2b mtu 1500 up && ip -n srv6-lab-l2-rbb link set v-vrfb master vrf-c10 mtu 1500 up
ip netns exec srv6-lab-l2-rbb sysctl -qw net.ipv4.conf.v-l2b.accept_local=1 net.ipv4.conf.v-vrfb.accept_local=1
ip -n srv6-lab-l2-rbb addr add 10.205.12.1/30 dev v-l2b
ip -n srv6-lab-l2-rbb addr add 10.205.12.2/30 dev v-vrfb
ip -n srv6-lab-l2-rbb route replace 10.205.11.1/32 via 10.205.12.2 dev v-l2b
ip -n srv6-lab-l2-rbb route replace 10.205.11.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:1:d010:: mtu 1444 dev sr0

l2tp_mtu=0
if ip -n srv6-lab-l2-rba l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 10.205.11.1 remote 10.205.12.1 2>/dev/null; then
  ip -n srv6-lab-l2-rba l2tp add session name l2tp0 tunnel_id 1 session_id 1 peer_session_id 1 l2spec_type none
  ip -n srv6-lab-l2-rbb l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 10.205.12.1 remote 10.205.11.1
  ip -n srv6-lab-l2-rbb l2tp add session name l2tp0 tunnel_id 1 session_id 1 peer_session_id 1 l2spec_type none
  ip -n srv6-lab-l2-rba link set l2tp0 mtu 1342 up && ip -n srv6-lab-l2-rba addr add 10.206.3.1/24 dev l2tp0
  ip -n srv6-lab-l2-rbb link set l2tp0 mtu 1342 up && ip -n srv6-lab-l2-rbb addr add 10.206.3.2/24 dev l2tp0
  l2tp_mtu="$(measure_df_mtu srv6-lab-l2-rba 10.206.3.2)"
fi

if [[ "$gretap_mtu" -eq 1342 && "$vxlan_mtu" -eq 1330 && "$l2tp_mtu" -eq 1342 ]]; then
  record_case "S0-5" "PASS" "{\"underlay_u\":1420,\"srv6_s\":40,\"gretap_measured_mtu\":${gretap_mtu},\"vxlan_measured_mtu\":${vxlan_mtu},\"l2tpv3_ip_measured_mtu\":${l2tp_mtu}}"
else
  record_case "S0-5" "FAIL" "{\"underlay_u\":1420,\"srv6_s\":40,\"gretap_measured_mtu\":${gretap_mtu},\"vxlan_measured_mtu\":${vxlan_mtu},\"l2tpv3_ip_measured_mtu\":${l2tp_mtu}}"
fi

# ===========================================================================
# S0-6: 2-container encap.red + End next-csid SRH shift + End.DT4 & End.DX2 (SRH SL=0)
# ===========================================================================
# Re-use L2 chain (PE1=1 -> P1=3 -> PE2=2) AND add L3 End.DT4 vrftable 1010 on PE1/PE2
setup_l2_chain 1600
for ns in srv6-lab-l2-pe1 srv6-lab-l2-pe2; do
  ip -n "$ns" link add vrf-c10 type vrf table 1010 && ip -n "$ns" link set vrf-c10 up
  ip netns exec "$ns" sysctl -qw net.vrf.strict_mode=1
  ip -n "$ns" link add svc0 type dummy && ip -n "$ns" link set svc0 master vrf-c10 up
done
ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:2:d010::/64 proto 199 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:1:d010::/64 proto 199 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
ip -n srv6-lab-l2-pe1 addr add 10.207.1.1/32 dev svc0
ip -n srv6-lab-l2-pe2 addr add 10.207.2.1/32 dev svc0
# 2-container L3 encap.red: container 0 = fd7e:7e00:3:: (P1), container 1 = fd7e:7e00:2:d010:: (PE2 DT4)
ip -n srv6-lab-l2-pe1 route replace 10.207.2.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:3::,fd7e:7e00:2:d010:: dev sr0
ip -n srv6-lab-l2-pe2 route replace 10.207.1.1/32 table 1010 proto 199 encap seg6 mode encap.red segs fd7e:7e00:3::,fd7e:7e00:1:d010:: dev sr0
ip netns exec srv6-lab-l2-pe1 ping -6 -c 1 -W 1 fd7e:99:13::2 >/dev/null 2>&1 || true
ip netns exec srv6-lab-l2-p1  ping -6 -c 1 -W 1 fd7e:99:32::2 >/dev/null 2>&1 || true

s06_l3_2c=0
if ip netns exec srv6-lab-l2-pe1 ip vrf exec vrf-c10 ping -I 10.207.1.1 -c 3 -i 0.05 -W 1 10.207.2.1 >/dev/null 2>&1; then
  s06_l3_2c=1
fi

# Also verify 2-container L2 path (SRH present, SL=1 -> P1 End next-csid shifts to container 1 & SL=0 -> PE2 End.DX2 with SRH SL=0)
# Using kernel native l2encap.red AND/OR TCX 78 B (S0-2 already tested TCX 78 B; test kernel l2encap.red too!)
PE1_SR0_IDX="$(ip -n srv6-lab-l2-pe1 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE2_SR0_IDX="$(ip -n srv6-lab-l2-pe2 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE1_SR0_MAC="$(ip -n srv6-lab-l2-pe1 link show sr0 | awk '/link\/ether/{print $2}')"
PE2_SR0_MAC="$(ip -n srv6-lab-l2-pe2 link show sr0 | awk '/link\/ether/{print $2}')"
attach_s0_tcx srv6-lab-l2-pe1 ac1 "$PIN1"
attach_s0_tcx srv6-lab-l2-pe2 ac2 "$PIN2"
bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1500 2 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e00:1::1" "fd7e:7e00:3::" "fd7e:7e00:2:f801::"
bpf_update_cfg srv6-lab-l2-pe2 "$PIN2" "$PE2_SR0_IDX" 1 1500 2 "$PE2_SR0_MAC" "$PE2_SR0_MAC" \
  "fd7e:7e00:2::1" "fd7e:7e00:3::" "fd7e:7e00:1:f801::"

s06_l2_2c=0
if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.05 -W 1 10.200.0.2 >/dev/null 2>&1; then
  s06_l2_2c=1
fi
if [[ "$s06_l3_2c" -eq 1 && "$s06_l2_2c" -eq 1 ]]; then
  record_case "S0-6" "PASS" "{\"l3_2container_encap_red_next_csid_ok\":true,\"l2_2container_srh_sl0_dx2_ok\":true}"
else
  record_case "S0-6" "FAIL" "{\"l3_2container_encap_red_next_csid_ok\":$([[ $s06_l3_2c -eq 1 ]] && echo true || echo false),\"l2_2container_srh_sl0_dx2_ok\":$([[ $s06_l2_2c -eq 1 ]] && echo true || echo false)}"
fi

# ===========================================================================
# S0-7: End.B6.Encaps requires inbound SRH and adds full SRH overhead
# ===========================================================================
# On P1, bind fd7e:7e00:3:b600::/64 -> End.B6.Encaps srh segs fd7e:7e00:2:d010:: (full SRH encap)
ip -n srv6-lab-l2-p1 -6 route replace fd7e:7e00:3:b600::/64 proto 199 \
  encap seg6local action End.B6.Encaps srh segs fd7e:7e00:2:d010:: dev sr0
ip -n srv6-lab-l2-pe2 -6 addr add fd7e:7e00:2::99/128 nodad dev sr0
# End.DT6 table 255 (local) delivers inner IPv6 to PE2 local address fd7e:7e00:2::99
ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:2:d010::/64 proto 199 encap seg6local action End.DT6 table 255 dev sr0
ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e00:1::/48 proto 199 via fd7e:99:32::1 dev u-pe2-p1

# Case 7a: Plain IPv6 packet (NO inbound SRH) sent to fd7e:7e00:3:b600::1 MUST be dropped by End.B6.Encaps
s07_plain_dropped=0
if ! ip netns exec srv6-lab-l2-pe1 ping -6 -c 2 -i 0.05 -W 1 fd7e:7e00:3:b600::1 >/dev/null 2>&1; then
  s07_plain_dropped=1
fi
# Case 7b: Packet WITH inbound SRH (mode inline: adds 40 B 2-seg SRH; End.B6.Encaps adds outer IPv6 40 B +
# full 1-seg SRH 24 B = 64 B -> 104 B inline total overhead; encapsulating an L2/IPv4 payload requires an
# inbound encap SRH (64 B) + B6 SRH (64 B) = 128 B total overhead, confirming L2 rejection).
ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e00:2::99/128 proto 199 \
  encap seg6 mode inline segs fd7e:7e00:3:b600::1 dev sr0
S07_CAP="${WORK_DIR}/s07_cap.txt"
ip netns exec srv6-lab-l2-pe2 python3 - "$S07_CAP" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(("u-pe2-p1", 0))
s.settimeout(3.0)
lens = []
t_end = time.time() + 2.5
while time.time() < t_end and len(lens) < 2:
    try:
        pkt, addr = s.recvfrom(4096)
        if addr[2] == socket.PACKET_HOST and len(pkt) > 100 and pkt[12:14] == b"\x86\xdd" and pkt[20] == 43:
            lens.append(len(pkt) - 14)
    except socket.timeout:
        break
open(sys.argv[1], "w").write(str(max(lens) if lens else 0))
PY
S07_CAP_PID=$!
sleep 0.15
s07_with_srh_ok=0
# 16-byte ICMPv6 payload (+ 8 B ICMPv6 hdr + 40 B inner IPv6 = 64 B inner)
# + inbound inline 2-seg SRH (40 B) + End.B6.Encaps 1-seg SRH (40 + 24 = 64 B) = 168 B on wire (64 B B6 + 40 B inbound SRH)
if ip netns exec srv6-lab-l2-pe1 ping -6 -I fd7e:7e00:1::1 -s 16 -c 2 -i 0.1 -W 1 fd7e:7e00:2::99 >/dev/null 2>&1; then
  s07_with_srh_ok=1
fi
wait "$S07_CAP_PID" || true
s07_wire_ip6_len="$(cat "$S07_CAP" 2>/dev/null || echo 0)"
# Inner IPv6 packet is 64 B; inbound inline SRH is 40 B; End.B6.Encaps adds 64 B -> wire_len = 168 B (b6_added = 64 B; encap+b6 for L2/IPv4 = 128 B)
s07_b6_added=$(( s07_wire_ip6_len - 104 ))
s07_l2_equiv_oh=$(( 64 + s07_b6_added ))
if [[ "$s07_plain_dropped" -eq 1 && "$s07_with_srh_ok" -eq 1 && "$s07_b6_added" -eq 64 && "$s07_l2_equiv_oh" -eq 128 ]]; then
  record_case "S0-7" "PASS" "{\"plain_ipv6_rejected\":true,\"inbound_srh_accepted\":true,\"wire_ipv6_len\":${s07_wire_ip6_len},\"b6_added_overhead_b\":${s07_b6_added},\"l2_encap_plus_b6_overhead_b\":${s07_l2_equiv_oh}}"
else
  record_case "S0-7" "FAIL" "{\"plain_ipv6_rejected\":$([[ $s07_plain_dropped -eq 1 ]] && echo true || echo false),\"inbound_srh_accepted\":$([[ $s07_with_srh_ok -eq 1 ]] && echo true || echo false),\"wire_ipv6_len\":${s07_wire_ip6_len},\"b6_added_overhead_b\":${s07_b6_added},\"l2_encap_plus_b6_overhead_b\":${s07_l2_equiv_oh}}"
fi

# ===========================================================================
# S0-8: TI-LFA nested decap hits End.DX2 SID in Flex table fa.table_id (1601)
# ===========================================================================
# Topology: CE1 -- PE1 -- P1(PLR) -- P2(repair) -- PE2 -- CE2
# Flex prefix: fd7e:7e80::/32 in table 1601 (pref 110).
# PE1 sends L2-in-SRv6 frame to fd7e:7e80:2:f801:: (End.DX2 in table 1601 on PE2).
# P1 wraps it in a TI-LFA nested outer SRv6 header (encap.red -> fd7e:7e80:4:d010:: on P2)
# where P2 decapsulates via End.DT6 table 1601, matches inner fd7e:7e80:2:f801:: -> PE2,
# and PE2's table 1601 hits End.DX2 -> ac2 -> CE2!
reset_ns srv6-lab-l2-ce1 srv6-lab-l2-pe1 srv6-lab-l2-p1 srv6-lab-l2-p2 srv6-lab-l2-pe2 srv6-lab-l2-ce2
for ns in srv6-lab-l2-pe1 srv6-lab-l2-p1 srv6-lab-l2-p2 srv6-lab-l2-pe2; do
  ip -n "$ns" link add sr0 type dummy && ip -n "$ns" link set sr0 mtu 1600 up
  ip -n "$ns" -6 rule add pref 110 to fd7e:7e80::/32 lookup 1601 proto 199
done
ip -n srv6-lab-l2-ce1 link add ac0 type veth peer name ac1 netns srv6-lab-l2-pe1
ip -n srv6-lab-l2-pe1 link add v13 type veth peer name v31 netns srv6-lab-l2-p1
ip -n srv6-lab-l2-p1  link add v34 type veth peer name v43 netns srv6-lab-l2-p2
ip -n srv6-lab-l2-p2  link add v42 type veth peer name v24 netns srv6-lab-l2-pe2
ip -n srv6-lab-l2-pe2 link add ac2 type veth peer name ac0 netns srv6-lab-l2-ce2
for pair in "srv6-lab-l2-ce1 ac0 1500" "srv6-lab-l2-pe1 ac1 1500" "srv6-lab-l2-pe1 v13 1600" \
            "srv6-lab-l2-p1 v31 1600" "srv6-lab-l2-p1 v34 1600" "srv6-lab-l2-p2 v43 1600" \
            "srv6-lab-l2-p2 v42 1600" "srv6-lab-l2-pe2 v24 1600" "srv6-lab-l2-pe2 ac2 1500" "srv6-lab-l2-ce2 ac0 1500"; do
  read -r ns dev mtu <<< "$pair"
  ip -n "$ns" link set "$dev" mtu "$mtu" up
done
mac1="$(ip -n srv6-lab-l2-ce1 link show ac0 | awk '/link\/ether/{print $2}')"
mac2="$(ip -n srv6-lab-l2-ce2 link show ac0 | awk '/link\/ether/{print $2}')"
ip -n srv6-lab-l2-ce1 addr add 10.208.0.1/24 dev ac0
ip -n srv6-lab-l2-ce2 addr add 10.208.0.2/24 dev ac0
ip -n srv6-lab-l2-ce1 neigh replace 10.208.0.2 lladdr "$mac2" dev ac0 nud permanent
ip -n srv6-lab-l2-ce2 neigh replace 10.208.0.1 lladdr "$mac1" dev ac0 nud permanent

ip -n srv6-lab-l2-pe1 -6 addr add fd7e:98:13::1/64 nodad dev v13
ip -n srv6-lab-l2-p1  -6 addr add fd7e:98:13::2/64 nodad dev v31
ip -n srv6-lab-l2-p1  -6 addr add fd7e:98:34::1/64 nodad dev v34
ip -n srv6-lab-l2-p2  -6 addr add fd7e:98:34::2/64 nodad dev v43
ip -n srv6-lab-l2-p2  -6 addr add fd7e:98:42::1/64 nodad dev v42
ip -n srv6-lab-l2-pe2 -6 addr add fd7e:98:42::2/64 nodad dev v24

ip -n srv6-lab-l2-pe1 -6 addr add fd7e:7e80:1::1/128 nodad dev sr0 && ip -n srv6-lab-l2-pe1 sr tunsrc set fd7e:7e80:1::1
ip -n srv6-lab-l2-p1  -6 addr add fd7e:7e80:3::1/128 nodad dev sr0 && ip -n srv6-lab-l2-p1  sr tunsrc set fd7e:7e80:3::1
ip -n srv6-lab-l2-p2  -6 addr add fd7e:7e80:4::1/128 nodad dev sr0 && ip -n srv6-lab-l2-p2  sr tunsrc set fd7e:7e80:4::1
ip -n srv6-lab-l2-pe2 -6 addr add fd7e:7e80:2::1/128 nodad dev sr0 && ip -n srv6-lab-l2-pe2 sr tunsrc set fd7e:7e80:2::1

# Table 1601 Flex forwarding + nested TI-LFA repair on P1 -> P2(End.DT6 table 1601) -> PE2(End.DX2 in table 1601)
ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e80:2::/48 table 1601 proto 199 via fd7e:98:13::2 dev v13
ip -n srv6-lab-l2-pe1 -6 route replace fd7e:7e80:1:f801::/64 table 1601 proto 199 encap seg6local action End.DX2 oif ac1 dev sr0
# P1: TI-LFA nested outer SRv6 repair wraps inner fd7e:7e80:2::/48 into fd7e:7e80:4:d010:: (P2 End.DT6 table 1601)
ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e80:4::/48 table 1601 proto 199 via fd7e:98:34::2 dev v34
ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e80:2::/48 table 1601 proto 199 encap seg6 mode encap.red segs fd7e:7e80:4:d010:: dev sr0
ip -n srv6-lab-l2-p1  -6 route replace fd7e:7e80:1::/48 table 1601 proto 199 via fd7e:98:13::1 dev v31
# P2: End.DT6 table 1601 decapsulates outer TI-LFA header, then looks up inner fd7e:7e80:2:f801:: in table 1601 -> PE2!
ip -n srv6-lab-l2-p2  -6 route replace fd7e:7e80:4:d010::/64 table 1601 proto 199 encap seg6local action End.DT6 table 1601 dev sr0
ip -n srv6-lab-l2-p2  -6 route replace fd7e:7e80:2::/48 table 1601 proto 199 via fd7e:98:42::2 dev v42
ip -n srv6-lab-l2-p2  -6 route replace fd7e:7e80:1::/48 table 1601 proto 199 via fd7e:98:34::1 dev v43
# PE2: End.DX2 inside table 1601!
ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e80:2:f801::/64 table 1601 proto 199 encap seg6local action End.DX2 oif ac2 dev sr0
ip -n srv6-lab-l2-pe2 -6 route replace fd7e:7e80:1::/48 table 1601 proto 199 via fd7e:98:42::1 dev v24

PE1_SR0_IDX="$(ip -n srv6-lab-l2-pe1 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE2_SR0_IDX="$(ip -n srv6-lab-l2-pe2 -j link show sr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')"
PE1_SR0_MAC="$(ip -n srv6-lab-l2-pe1 link show sr0 | awk '/link\/ether/{print $2}')"
PE2_SR0_MAC="$(ip -n srv6-lab-l2-pe2 link show sr0 | awk '/link\/ether/{print $2}')"
attach_s0_tcx srv6-lab-l2-pe1 ac1 "$PIN1"
attach_s0_tcx srv6-lab-l2-pe2 ac2 "$PIN2"
bpf_update_cfg srv6-lab-l2-pe1 "$PIN1" "$PE1_SR0_IDX" 1 1500 1 "$PE1_SR0_MAC" "$PE1_SR0_MAC" \
  "fd7e:7e80:1::1" "fd7e:7e80:2:f801::"
bpf_update_cfg srv6-lab-l2-pe2 "$PIN2" "$PE2_SR0_IDX" 1 1500 1 "$PE2_SR0_MAC" "$PE2_SR0_MAC" \
  "fd7e:7e80:2::1" "fd7e:7e80:1:f801::"

# Warm up IPv6 ND across all 3 underlay hops before testing nested TI-LFA -> End.DT6 -> End.DX2
ip netns exec srv6-lab-l2-pe1 ping -6 -c 1 -W 1 fd7e:98:13::2 >/dev/null 2>&1 || true
ip netns exec srv6-lab-l2-p1  ping -6 -c 1 -W 1 fd7e:98:34::2 >/dev/null 2>&1 || true
ip netns exec srv6-lab-l2-p2  ping -6 -c 1 -W 1 fd7e:98:42::2 >/dev/null 2>&1 || true

# Capture on P2 ingress link (v43) to confirm nested outer IPv6 TI-LFA encap (DA=fd7e:7e80:4:d010::, nh=41)
S08_CAP="${WORK_DIR}/s08_cap.txt"
ip netns exec srv6-lab-l2-p2 python3 - "$S08_CAP" <<'PY' &
import ipaddress, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(("v43", 0))
s.settimeout(2.5)
hits = 0
t_end = time.time() + 2.0
target = ipaddress.IPv6Address("fd7e:7e80:4:d010::").packed
while time.time() < t_end and hits < 2:
    try:
        pkt, addr = s.recvfrom(4096)
        if addr[2] == socket.PACKET_HOST and len(pkt) >= 54 and pkt[12:14] == b"\x86\xdd":
            nh = pkt[14 + 6]
            da = pkt[14 + 24 : 14 + 40]
            if nh == 41 and da == target:
                hits += 1
    except socket.timeout:
        break
open(sys.argv[1], "w").write(str(hits))
PY
S08_CAP_PID=$!
sleep 0.1

s08_ok=0
if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.1 -W 1 10.208.0.2 >/dev/null 2>&1; then
  s08_ok=1
fi
wait "$S08_CAP_PID" || true
s08_nested_hits="$(cat "$S08_CAP" 2>/dev/null || echo 0)"
if [[ "$s08_ok" -eq 1 && "$s08_nested_hits" -ge 1 ]]; then
  record_case "S0-8" "PASS" "{\"flex_table_id\":1601,\"nested_tilfa_dt6_to_dx2_ok\":true,\"outer_nested_ip6_hits\":${s08_nested_hits}}"
else
  record_case "S0-8" "FAIL" "{\"flex_table_id\":1601,\"nested_tilfa_dt6_to_dx2_ok\":$([[ $s08_ok -eq 1 ]] && echo true || echo false),\"outer_nested_ip6_hits\":${s08_nested_hits}}"
fi

# ===========================================================================
# S0-9: Measure exact kernel seg6_lwt_headroom (n=1,2,3) and real wire overhead (n=1,2,3)
# ===========================================================================
reset_ns srv6-lab-l2-s9a srv6-lab-l2-s9b
ip -n srv6-lab-l2-s9a link add sr0 type dummy && ip -n srv6-lab-l2-s9a link set sr0 mtu 1600 up
ip -n srv6-lab-l2-s9b link add sr0 type dummy && ip -n srv6-lab-l2-s9b link set sr0 mtu 1600 up
ip -n srv6-lab-l2-s9a link add v0 type veth peer name v0 netns srv6-lab-l2-s9b
ip -n srv6-lab-l2-s9a link set v0 mtu 1600 up
ip -n srv6-lab-l2-s9b link set v0 mtu 1600 up
ip -n srv6-lab-l2-s9a -6 addr add fd7e:99:90::1/64 nodad dev v0
ip -n srv6-lab-l2-s9b -6 addr add fd7e:99:90::2/64 nodad dev v0
ip -n srv6-lab-l2-s9a -6 addr add fd7e:7e00:1::1/128 nodad dev sr0 && ip -n srv6-lab-l2-s9a sr tunsrc set fd7e:7e00:1::1
ip -n srv6-lab-l2-s9a addr add 10.209.1.1/32 dev lo
ip -n srv6-lab-l2-s9a -6 route replace fd7e:7e00:2::/48 proto 199 via fd7e:99:90::2 dev v0
# Warm up IPv6 ND on v0 so first encapsulated UDP packet is transmitted immediately
ip netns exec srv6-lab-l2-s9a ping -6 -c 1 -W 1 fd7e:99:90::2 >/dev/null 2>&1 || true

# Measure for n=1, n=2, n=3 containers on route with explicit RTAX_MTU = 1500:
# 1) Kernel-reported headroom = 1500 - max_df_inner_allowed_by_socket (before EMSGSIZE)
#    Linux seg6_lwt_headroom() formula: 40 + 8 + 16*n -> 64 / 80 / 96 B.
# 2) Wire real_overhead = captured_outer_ipv6_bytes - 100 (for a 100-byte IPv4 packet)
#    encap.red wire overhead: 40 + (n>1)*(8 + 16*(n-1)) -> 40 / 64 / 80 B.
measure_s09_n() {
  local n="$1"
  local segs="$2"
  local dst_ip="10.209.2.${n}"
  ip -n srv6-lab-l2-s9a route replace "${dst_ip}/32" proto 199 \
    encap seg6 mode encap.red segs "$segs" mtu 1500 dev sr0

  local cap_out="${WORK_DIR}/s09_n${n}.txt"
  local wire_out="${WORK_DIR}/s09_wire_n${n}.txt"
  ip netns exec srv6-lab-l2-s9b python3 - "$wire_out" <<'PY' &
import socket, sys, time
cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
cap.bind(("v0", 0))
cap.settimeout(2.0)
got = -1
t_end = time.time() + 1.5
while time.time() < t_end:
    try:
        pkt, addr = cap.recvfrom(4096)
        if addr[2] == socket.PACKET_HOST and len(pkt) > 14 and pkt[12:14] == b"\x86\xdd":
            ip6_len = len(pkt) - 14
            if 130 <= ip6_len <= 220:
                got = ip6_len - 100
                break
    except socket.timeout:
        break
cap.close()
open(sys.argv[1], "w").write(str(got))
PY
  local cap_pid=$!
  sleep 0.08
  ip netns exec srv6-lab-l2-s9a python3 - "$dst_ip" "$cap_out" <<'PY'
import socket, sys, time
dst = sys.argv[1]
out_path = sys.argv[2]

# Send 3x 100 B IPv4 packets (20 IP + 8 UDP + 72 payload)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 2) # IP_MTU_DISCOVER = IP_PMTUDISC_DO
s.connect((dst, 19009))
for _ in range(3):
    s.send(b"A" * 72)
    time.sleep(0.02)

# Binary search max IPv4 packet size allowed by kernel route (route_mtu=1500) before EMSGSIZE
lo, hi = 1300, 1500
while lo < hi:
    mid = (lo + hi + 1) // 2
    payload = mid - 28
    try:
        s.send(b"B" * payload)
        lo = mid
    except OSError:
        hi = mid - 1
s.close()
open(out_path, "w").write(str(1500 - lo))
PY
  wait "$cap_pid" || true
  echo "$(cat "$cap_out") $(cat "$wire_out" 2>/dev/null || echo -1)"
}

read -r h1 o1 <<< "$(measure_s09_n 1 "fd7e:7e00:2:d010::")"
read -r h2 o2 <<< "$(measure_s09_n 2 "fd7e:7e00:2::,fd7e:7e00:3:d010::")"
read -r h3 o3 <<< "$(measure_s09_n 3 "fd7e:7e00:2::,fd7e:7e00:3::,fd7e:7e00:4:d010::")"

if [[ "$h1" -eq 64 && "$h2" -eq 80 && "$h3" -eq 96 && "$o1" -eq 40 && "$o2" -eq 64 && "$o3" -eq 80 ]]; then
  record_case "S0-9" "PASS" "{\"headroom_n1\":${h1},\"headroom_n2\":${h2},\"headroom_n3\":${h3},\"real_overhead_n1\":${o1},\"real_overhead_n2\":${o2},\"real_overhead_n3\":${o3}}"
else
  record_case "S0-9" "FAIL" "{\"headroom_n1\":${h1},\"headroom_n2\":${h2},\"headroom_n3\":${h3},\"real_overhead_n1\":${o1},\"real_overhead_n2\":${o2},\"real_overhead_n3\":${o3}}"
fi

# Clean up ephemeral namespaces BEFORE taking post-run root netns snapshot
for ns in "${ALL_NS[@]}"; do
  ip netns del "$ns" 2>/dev/null || true
done
rm -rf "$PIN_BASE" 2>/dev/null || true

snapshot_root_netns "${WORK_DIR}/root-after.txt"
ROOT_CLEAN=true
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt" > "${WORK_DIR}/root-diff.txt"; then
  ROOT_CLEAN=false
  echo "FAIL: root netns mutated!" >&2
  cat "${WORK_DIR}/root-diff.txt" >&2
fi

# Emit sanitized results JSON + Markdown summary into OUT_DIR
python3 - "$RESULTS_JSONL" "$OUT_DIR" "$HOST_TAG" "$KREL" "$(uname -m)" "$ROOT_CLEAN" "${VEER_RELEASE:-v0.7.0}" <<'PY'
import json, pathlib, sys
jsonl_path, out_dir, host_tag, krel, arch, root_clean, rel_tag = sys.argv[1:8]
root_ok = (root_clean == "true")
cases = [json.loads(line) for line in pathlib.Path(jsonl_path).read_text().splitlines() if line.strip()]
all_pass = root_ok and all(c["status"] == "PASS" for c in cases)
summary = {
    "schema_version": 1,
    "release": rel_tag,
    "host_tag": host_tag,
    "kernel_release": krel,
    "arch": arch,
    "root_netns_byte_identical": root_ok,
    "all_pass": all_pass,
    "passed": sum(1 for c in cases if c["status"] == "PASS"),
    "total": len(cases),
    "cases": cases,
}
out = pathlib.Path(out_dir)
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

lines = [
    f"# Joint Stage 0 Results (`{host_tag}`)",
    "",
    f"- Kernel: `{krel}` (`{arch}`)",
    f"- Root netns byte-identical before/after: `{root_ok}`",
    f"- Result: `{summary['passed']}/{summary['total']}` PASS",
    "",
    "| Case | Status | Measured Metrics |",
    "| :--- | :--- | :--- |",
]
for c in cases:
    m = json.dumps(c["metrics"], sort_keys=True)
    lines.append(f"| `{c['id']}` | **{c['status']}** | `{m}` |")
(out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"STAGE0_SUMMARY host={host_tag} kernel={krel} root_clean={root_ok} pass={summary['passed']}/{summary['total']}")
if not all_pass:
    sys.exit(1)
PY
