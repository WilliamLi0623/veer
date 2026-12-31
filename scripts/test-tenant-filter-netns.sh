#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Real-traffic test of the tenant SRv6 ingress filter of te_tc_classifier.bpf.o, attached with TCX
# at the ingress of veth-te like scripts/ebpf/attach-ebpf.sh does. It covers what a
# BPF_PROG_TEST_RUN cannot: what the kernel does to a frame before the hook.
#
#   1. Before the first sync: the two default SID blocks are dropped, as in v0.8.1.
#   2. After `veerctl ebpf sid-sync`: a SID destination is dropped, another one delivered; no loss
#      across repeated syncs; ordinary TCP (large segments with the payload in page fragments)
#      passes untouched.
#   3. One VLAN tag (taken off by the kernel before the hook): parsed like an untagged frame.
#   4. Stacked priority tags: dropped by the classifier. Without the check the stack strips both
#      tags and delivers the packet, SID destination included.
#   5. Headers in page fragments (a nonlinear skb): filtered like linear ones, in both directions
#      (a SID destination and the probe port dropped, other traffic delivered).
#   6. Frames that end inside the IPv4 or IPv6 header: dropped by the classifier.
#   7. IPv4 UDP to the probe and S-BFD ports, whole and as a first fragment: dropped.
#   8. Tunnel packets: a GRE packet to this node's own tunnel does not get its inner packet past the
#      filter, and neither does one to an address behind this node (the default policy, drop all).
#   9. The root netns is unchanged.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VEERCTL_BIN="${VEERCTL_BIN:-${REPO_ROOT}/target/ci-fast/veerctl}"
BPF_DIR="${BPF_DIR:-${REPO_ROOT}/ebpf}"
BPFTOOL="${BPFTOOL:-bpftool}"

[[ -x "$VEERCTL_BIN" ]] || { echo "ERROR: missing executable $VEERCTL_BIN" >&2; exit 1; }
[[ -f "${BPF_DIR}/te_tc_classifier.bpf.o" ]] || { echo "ERROR: missing ${BPF_DIR}/te_tc_classifier.bpf.o" >&2; exit 1; }
for tool in "$BPFTOOL" python3 nsenter nstat; do
  command -v "$tool" >/dev/null || { echo "ERROR: missing $tool" >&2; exit 1; }
done
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel is non-zero; refusing to proceed" >&2
  exit 1
fi

# Names and pins are this run's own, so two runs do not remove each other's.
mountpoint -q /sys/fs/bpf || { echo "ERROR: /sys/fs/bpf is not mounted (mount -t bpf bpffs /sys/fs/bpf)" >&2; exit 1; }
RT="srv6-lab-tf-$$"
CLI="srv6-lab-tfc-$$"
PIN="/sys/fs/bpf/veer_tf_$$"
CTL=("$VEERCTL_BIN" ebpf --pin-dir "${PIN}/maps")
OWN_PIN=0
OWN_RT=0
OWN_CLI=0
BG_PIDS=()
# A frame longer than one page is what makes the packet socket put the payload in page fragments.
PAGE_SIZE="$(getconf PAGESIZE)"
NL_SIZE=$(( PAGE_SIZE + 904 ))
(( NL_SIZE <= 60000 )) || { echo "ERROR: page size ${PAGE_SIZE} is too large for the nonlinear cases" >&2; exit 1; }
MTU=$(( NL_SIZE + 500 ))
WORK_DIR="$(mktemp -d /tmp/veer-t2-tf.XXXXXX)"

snapshot_root_netns() {
  {
    echo "=== IP4 ROUTES ==="; ip -4 route show table all 2>/dev/null | sort
    echo "=== IP6 ROUTES ==="; ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== IP4 RULES ==="; ip -4 rule show 2>/dev/null | sort
    echo "=== IP6 RULES ==="; ip -6 rule show 2>/dev/null | sort
    echo "=== LINKS ==="; ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sort
  } > "$1"
}

# Waits for a background child and forgets it, so that cleanup never signals a reused PID.
reap() {
  local rc=0 pid kept=()
  wait "$1" || rc=$?
  for pid in "${BG_PIDS[@]}"; do [[ "$pid" == "$1" ]] || kept+=("$pid"); done
  BG_PIDS=("${kept[@]}")
  return "$rc"
}

cleanup() {
  local pid
  for pid in "${BG_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if [[ "$OWN_RT" == 1 ]]; then ip netns del "$RT" 2>/dev/null || true; fi
  if [[ "$OWN_CLI" == 1 ]]; then ip netns del "$CLI" 2>/dev/null || true; fi
  if [[ "$OWN_PIN" == 1 ]]; then rm -rf "$PIN" || true; fi
  rm -rf "$WORK_DIR"
  return 0
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Loading the module creates gre0 in the root netns; do that before the snapshot.
modprobe ip_gre 2>/dev/null || true
snapshot_root_netns "${WORK_DIR}/root.before"
ip netns add "$RT"
OWN_RT=1
ip netns add "$CLI"
OWN_CLI=1
ip -n "$CLI" link add veth-cli mtu "$MTU" type veth peer name veth-te mtu "$MTU" netns "$RT"
ip -n "$CLI" link set veth-cli address 02:00:00:00:00:0a up
ip -n "$RT" link set veth-te address 02:00:00:00:00:0b up
ip -n "$CLI" link set lo up
ip -n "$RT" link set lo up
ip -n "$CLI" addr add 2001:db8:a::2/64 dev veth-cli nodad
ip -n "$RT" addr add 2001:db8:a::1/64 dev veth-te nodad
ip -n "$CLI" addr add 192.0.2.2/24 dev veth-cli
ip -n "$RT" addr add 192.0.2.1/24 dev veth-te
ip -n "$CLI" -6 route add default via 2001:db8:a::1 proto 199
ip -n "$CLI" route add default via 192.0.2.1 proto 199
# Inside the uSID block: what a tenant must not reach. And two ordinary destinations.
ip -n "$RT" addr add fd7e:7e00:1::1/128 dev lo nodad
ip -n "$RT" addr add 2001:db8:b::1/128 dev lo nodad
ip -n "$RT" addr add 198.51.100.1/32 dev lo
ip netns exec "$RT" sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1

mkdir "$PIN"
OWN_PIN=1
"$BPFTOOL" prog loadall "${BPF_DIR}/te_tc_classifier.bpf.o" "${PIN}/progs" type tc pinmaps "${PIN}/maps"
# nsenter --net keeps the host /sys/fs/bpf visible (ip netns exec would hide it).
nsenter --net="/run/netns/${RT}" "$BPFTOOL" net attach tcx_ingress \
  pinned "${PIN}/progs/te_tc_classify_eth" dev veth-te

SID="fd7e:7e00:1::1"
V6="2001:db8:b::1"

cat > "${WORK_DIR}/send.py" <<'PY'
"""Sends 5 crafted frames from veth-cli. usage: send.py <kind> <dst> [opt=value ...]
kind: echo6 (ICMPv6 echo request), udp4 (IPv4 UDP with dport=), gre6 (GRE to dst, carrying an
ICMPv6 echo request to inner=). Options: tags=8100:0,8100:0
(in-band VLAN tags), size= (frame length to pad to), nonlinear=1 (send through a vnet-header
socket with hdr_len 14, so that only the Ethernet header is in the linear area), cut= (send only
the first N bytes of the frame), frag=first (set the more-fragments flag)."""
import socket, struct, sys

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

kind, dst = sys.argv[1], sys.argv[2]
opt = dict(a.split("=", 1) for a in sys.argv[3:])
size = int(opt.get("size", "0"))
eth = bytes.fromhex("02000000000b02000000000a")
for t in filter(None, opt.get("tags", "").split(",")):
    tpid, vid = t.split(":")
    eth += struct.pack("!HH", int(tpid, 16), int(vid))
if kind in ("echo6", "gre6"):
    src = socket.inet_pton(socket.AF_INET6, "2001:db8:a::2")
    d = socket.inet_pton(socket.AF_INET6, opt.get("inner", dst))
    body = b"veer-tf!" + b"\0" * max(0, size - len(eth) - 2 - 40 - 8 - 8)
    icmp = struct.pack("!BBHHH", 128, 0, 0, 0x7766, 1) + body
    icmp = icmp[:2] + struct.pack("!H", csum(src + d + struct.pack("!I3xB", len(icmp), 58) + icmp)) + icmp[4:]
    ip6 = struct.pack("!IHBB", 0x60000000, len(icmp), 58, 64) + src + d + icmp
    frame = eth + b"\x86\xdd" + ip6
    if kind == "gre6":
        gre = struct.pack("!HH", 0, 0x86DD) + ip6
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(gre), 1, 0, 64, 47, 0,
                         socket.inet_aton("192.0.2.2"), socket.inet_aton(dst))
        frame = eth + b"\x08\x00" + ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + gre
else:
    body = b"\0" * max(8, size - len(eth) - 2 - 20 - 8)
    udp = struct.pack("!HHHH", 40000, int(opt["dport"]), 8 + len(body), 0) + body
    frag = 0x2000 if opt.get("frag") == "first" else 0
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, frag, 64, 17, 0,
                     socket.inet_aton("192.0.2.2"), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    frame = eth + b"\x08\x00" + ip + udp
if "cut" in opt:
    frame = frame[: int(opt["cut"])]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("veth-cli", 0))
if opt.get("nonlinear") == "1":
    s.setsockopt(263, 15, 1)  # SOL_PACKET, PACKET_VNET_HDR
    # struct virtio_net_hdr: flags, gso_type, hdr_len, gso_size, csum_start, csum_offset
    frame = struct.pack("<BBHHHH", 0, 0, 14, 0, 0, 0) + frame
for _ in range(5):
    s.send(frame)
PY

sec_drops() {
  "${CTL[@]}" stats --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["color_stats"]["security_drops"]["packets"])'
}
counter() { # counter <nstat name>
  # -s: do not rewrite the history file that nstat keeps for the user in /tmp.
  ip netns exec "$RT" nstat -asz "$1" | awk -v n="$1" '$1==n{print $2}'
}

# expect <label> <stack counter> <delivered 0|5> <classifier drops 0|5> <send.py args...>
expect() {
  local label="$1" ctr="$2" want_in="$3" want_drop="$4"
  shift 4
  local in0 d0 got_in got_drop
  in0="$(counter "$ctr")"
  d0="$(sec_drops)"
  ip netns exec "$CLI" python3 "${WORK_DIR}/send.py" "$@"
  sleep 0.3
  got_in=$(( $(counter "$ctr") - in0 ))
  got_drop=$(( $(sec_drops) - d0 ))
  echo "  ${label}: reached the stack ${got_in}/5, dropped by the classifier ${got_drop}/5"
  [[ "$got_in" == "$want_in" && "$got_drop" == "$want_drop" ]] \
    || fail "${label}: expected ${want_in} delivered and ${want_drop} dropped"
}
ECHO=Icmp6InEchos
UDP=UdpNoPorts

echo "--- 1) Before the first sync the default SID blocks are dropped ---"
"${CTL[@]}" init-defaults --default-color 20 --ef-color 10 --af11-color 30 >/dev/null
expect "IPv6 to an ordinary destination before the sync" "$ECHO" 5 0 echo6 "$V6"
expect "IPv6 to a default SID block before the sync" "$ECHO" 0 5 echo6 "$SID"

echo "--- 2) After the sync: SID destinations dropped, others delivered ---"
"${CTL[@]}" sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f >/dev/null
expect "IPv6 to an ordinary destination" "$ECHO" 5 0 echo6 "$V6"
expect "IPv6 to a SID" "$ECHO" 0 5 echo6 "$SID"
# A second sync of the same prefixes, as on every veerd start, loses nothing.
ip netns exec "$CLI" ping -6 -i 0.01 -c 300 -W 1 -q "$V6" > "${WORK_DIR}/ping.out" 2>&1 &
PING_PID=$!
BG_PIDS+=("$PING_PID")
for _ in 1 2 3 4 5 6 7 8 9 10; do
  "${CTL[@]}" sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f >/dev/null
  sleep 0.2
done
reap "$PING_PID" || { cat "${WORK_DIR}/ping.out" >&2; fail "ping lost packets across repeated syncs"; }
grep -q " 0% packet loss" "${WORK_DIR}/ping.out" || { cat "${WORK_DIR}/ping.out" >&2; fail "ping lost packets across repeated syncs"; }
echo "  300 pings across 10 repeated syncs: no loss"

# Ordinary TCP, whose large segments keep the payload in page fragments: the classifier must
# neither drop nor damage them.
cat > "${WORK_DIR}/tcp.py" <<'PY'
import socket, sys
role, fam, addr = sys.argv[1], socket.AF_INET6 if ":" in sys.argv[2] else socket.AF_INET, sys.argv[2]
total = 8 * 1024 * 1024
if role == "serve":
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, 5001))
    srv.listen(1)
    srv.settimeout(15)
    print("ready", flush=True)
    conn, _ = srv.accept()
    conn.settimeout(15)
    got = 0
    while True:
        chunk = conn.recv(1 << 16)
        if not chunk:
            break
        got += len(chunk)
    sys.exit(0 if got == total else 1)
c = socket.create_connection((addr, 5001), timeout=5)
c.settimeout(10)
c.sendall(b"v" * total)
c.close()
PY
color20() {
  "${CTL[@]}" stats --json | python3 -c 'import json,sys; c=json.load(sys.stdin)["color_stats"]["color20"]; print(c["packets"], c["bytes"])'
}
# How large the segments were on average: shows whether a run really had some above 64 KiB (it
# depends on the speed of the machine; the test-run cases check that path deterministically).
avg_len() {
  local p0 b0 p1 b1
  read -r p0 b0 <<< "$1"
  read -r p1 b1 <<< "$(color20)"
  echo "average $(( (b1 - b0) / (p1 - p0 > 0 ? p1 - p0 : 1) )) bytes per packet"
}
tcp_n=0
tcp_transfer() { # tcp_transfer <destination> <label>
  local dst="$1" label="$2" ready d0 c0
  tcp_n=$(( tcp_n + 1 ))
  ready="${WORK_DIR}/tcp.ready.${tcp_n}"
  d0="$(sec_drops)"
  c0="$(color20)"
  ip netns exec "$RT" python3 "${WORK_DIR}/tcp.py" serve "$dst" > "$ready" &
  TCP_PID=$!
  BG_PIDS+=("$TCP_PID")
  for _ in $(seq 50); do grep -q ready "$ready" 2>/dev/null && break; sleep 0.1; done
  grep -q ready "$ready" 2>/dev/null || fail "${label}: the receiver did not start"
  ip netns exec "$CLI" python3 "${WORK_DIR}/tcp.py" send "$dst" || fail "${label}: the transfer failed"
  reap "$TCP_PID" || fail "${label}: the receiver did not get every byte"
  [[ "$(sec_drops)" == "$d0" ]] || fail "${label}: the classifier dropped segments"
  echo "  ${label}: complete, nothing dropped by the classifier ($(avg_len "$c0"))"
}
tcp_transfer "$V6" "8 MiB over TCP, IPv6"
tcp_transfer 198.51.100.1 "8 MiB over TCP, IPv4"
# BIG TCP: segments above 64 KiB carry a total length of 0 in the IPv4 header.
for dev_ns in "veth-cli $CLI" "veth-te $RT"; do
  read -r dev ns <<< "$dev_ns"
  ip -n "$ns" link set "$dev" gso_max_size 190000 gso_ipv4_max_size 190000 \
    gro_max_size 190000 gro_ipv4_max_size 190000 \
    || fail "cannot raise the GSO limits of ${dev} for the BIG TCP case"
done
tcp_transfer 198.51.100.1 "8 MiB over TCP, IPv4 with segments above 64 KiB"
tcp_transfer "$V6" "8 MiB over TCP, IPv6 with segments above 64 KiB"

echo "--- 3) One VLAN tag is taken off before the hook ---"
expect "priority-tagged to an ordinary destination" "$ECHO" 5 0 echo6 "$V6" tags=8100:0
expect "priority-tagged to a SID" "$ECHO" 0 5 echo6 "$SID" tags=8100:0
expect "priority-tagged IPv4 UDP" "$UDP" 5 0 udp4 198.51.100.1 dport=4000 tags=8100:0
expect "priority-tagged IPv4 UDP to the probe port" "$UDP" 0 5 udp4 198.51.100.1 dport=52010 tags=8100:0

echo "--- 4) Stacked tags are dropped ---"
expect "two priority tags to a SID" "$ECHO" 0 5 echo6 "$SID" tags=8100:0,8100:0
expect "802.1ad over 802.1Q to a SID" "$ECHO" 0 5 echo6 "$SID" tags=88a8:0,8100:0
expect "three priority tags to a SID" "$ECHO" 0 5 echo6 "$SID" tags=8100:0,8100:0,8100:0
expect "two priority tags to an ordinary destination" "$ECHO" 0 5 echo6 "$V6" tags=8100:0,8100:0
expect "two priority tags, IPv4 to the probe port" "$UDP" 0 5 udp4 198.51.100.1 dport=52010 tags=8100:0,8100:0

echo "--- 5) Headers in page fragments ---"
expect "nonlinear IPv6 to an ordinary destination" "$ECHO" 5 0 echo6 "$V6" size="$NL_SIZE" nonlinear=1
expect "nonlinear IPv6 to a SID" "$ECHO" 0 5 echo6 "$SID" size="$NL_SIZE" nonlinear=1
expect "nonlinear IPv4 UDP" "$UDP" 5 0 udp4 198.51.100.1 dport=4000 size="$NL_SIZE" nonlinear=1
expect "nonlinear IPv4 UDP to the probe port" "$UDP" 0 5 udp4 198.51.100.1 dport=52010 size="$NL_SIZE" nonlinear=1

echo "--- 6) Frames that end inside the IP header ---"
expect "frame ending inside the IPv4 header" "$UDP" 0 5 udp4 198.51.100.1 dport=4000 cut=26
expect "frame ending inside the IPv6 header" "$ECHO" 0 5 echo6 "$V6" cut=40

echo "--- 7) IPv4 control ports ---"
expect "IPv4 UDP to another port" "$UDP" 5 0 udp4 198.51.100.1 dport=4000
expect "IPv4 UDP to the probe port" "$UDP" 0 5 udp4 198.51.100.1 dport=52010
expect "IPv4 UDP to the S-BFD port" "$UDP" 0 5 udp4 198.51.100.1 dport=52030
expect "first fragment to the probe port" "$UDP" 0 5 udp4 198.51.100.1 dport=52010 frag=first
expect "first fragment to the S-BFD port" "$UDP" 0 5 udp4 198.51.100.1 dport=52030 frag=first

echo "--- 8) Tunnel packets ---"
ip -n "$RT" tunnel add gre-t mode gre local 192.0.2.1 remote 192.0.2.2 ttl 64
ip -n "$RT" link set gre-t up
expect "GRE to a local tunnel, inner packet to a SID" "$ECHO" 0 5 gre6 192.0.2.1 inner="$SID"
expect "GRE to a local tunnel, inner packet to an ordinary destination" "$ECHO" 0 5 gre6 192.0.2.1 inner="$V6"
expect "GRE to another address" "$ECHO" 0 5 gre6 198.51.100.1 inner="$V6"
# Without the classifier the tunnel does deliver: the cases above are not passing for want of one.
nsenter --net="/run/netns/${RT}" "$BPFTOOL" net detach tcx_ingress dev veth-te
expect "control without the classifier" "$ECHO" 5 0 gre6 192.0.2.1 inner="$SID"

echo "--- 9) Root netns unchanged ---"
ip netns del "$RT"
OWN_RT=0
ip netns del "$CLI"
OWN_CLI=0
rm -rf "$PIN"
OWN_PIN=0
snapshot_root_netns "${WORK_DIR}/root.after"
diff -u "${WORK_DIR}/root.before" "${WORK_DIR}/root.after" || fail "the root netns changed"

echo "TENANT_FILTER_NETNS_ALL_CHECKS_OK"
