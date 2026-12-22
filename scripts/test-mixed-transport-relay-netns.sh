#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Real-Kernel 3-Node Mixed IPv4/IPv6 Relay Path Verification (F13):
#   One end-to-end path whose segments run over different underlay protocols, chosen per segment.
#
#     A (1) ===== v6 primary 30 ms / v4 5 ms ===== B (2) ===== v4 primary / v6 ===== C (3)
#      \__________________________ v4 only, 25 ms ___________________________________/
#
#   Segment A-B: primary is IPv6, extra transport is IPv4 (IPv4 is faster in both directions).
#   Segment B-C: primary is IPv4 (B->C 40 ms, C->B 5 ms), extra transport is IPv6 (C->B 40 ms).
#
#   MR-1: IPv6 on B->C is slow (50 ms). The relay costs 5 + 40 = 45 ms, so A MUST use direct [1,3].
#   MR-2: only IPv6 on B->C improves (50 -> 5 ms). B moves that segment to IPv6 and A, which has no
#         transport of its own on that edge, MUST move to [1,2,3] (5 + 5 = 10 ms).
#   MR-3: underlay byte counters, RTT and the DF boundary prove A->B on IPv4, B->C on IPv6 and the
#         whole return path on IPv4, bounded by the narrower remote segment (inner MTU 1360).
#   MR-4: B loses IPv6 to C -> B->C falls back to IPv4, A returns to [1,3], traffic keeps flowing.
#   MR-5: IPv6 returns -> the mixed path is restored.
#   MR-6: `veerd --rollback` leaves no proto 199 state, keeps proto 4 fallbacks and the root netns.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
if [[ ! -x "$VEERD_BIN" ]]; then
  echo "ERROR: veerd binary not executable at '$VEERD_BIN'" >&2
  exit 1
fi

NS_A="srv6-lab-mr-a"
NS_B="srv6-lab-mr-b"
NS_C="srv6-lab-mr-c"
NSS=("$NS_A" "$NS_B" "$NS_C")
PORT_A=19591
PORT_B=19592
PORT_C=19593
TMP_DIR="$(mktemp -d /tmp/veer-mixed-relay.XXXXXX)"
PIDS=()

snapshot_root() {
  {
    echo "=== V4_ROUTES ==="
    ip -4 route show table all 2>/dev/null | sort
    echo "=== V6_ROUTES ==="
    ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== V4_RULES ==="
    ip -4 rule show 2>/dev/null | sort
    echo "=== V6_RULES ==="
    ip -6 rule show 2>/dev/null | sort
    echo "=== NEXTHOPS ==="
    ip nexthop show 2>/dev/null | sort
  } > "$1"
}

stop_daemons() {
  local p
  for p in "${PIDS[@]:-}"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  PIDS=()
}

cleanup_netns() {
  local ns
  stop_daemons
  for ns in "${NSS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}

cleanup_all() {
  cleanup_netns
  rm -rf "$TMP_DIR"
}
trap cleanup_all EXIT

dump_state() {
  local ns n
  for ns in "${NSS[@]}"; do
    echo "--- $ns: nexthops, SRv6 locators, VRF ---"
    ip -n "$ns" -6 nexthop show || true
    ip -n "$ns" -6 route show | grep '^fd7e' || true
    ip -n "$ns" route show table 1010 || true
  done
  for n in "$PORT_A" "$PORT_B" "$PORT_C"; do
    echo "--- API $n ---"
    curl -s --max-time 2 "http://127.0.0.1:${n}/v1/paths" || true
    echo
    curl -s --max-time 2 "http://127.0.0.1:${n}/v1/graph" || true
    echo
  done
  for n in 1 2 3; do
    echo "--- n${n}.log ---"
    tail -n 60 "${TMP_DIR}/n${n}.log" 2>/dev/null || true
  done
}

fail() {
  echo "FAIL: $*" >&2
  dump_state >&2
  exit 1
}

modprobe vrf 2>/dev/null || true
modprobe wireguard 2>/dev/null || true
cleanup_netns
snapshot_root "${TMP_DIR}/root-before.txt"

echo "=== [MR-0] Kernel $(uname -r): building 3-node lab with mixed IPv4/IPv6 WireGuard segments ==="
node_id=0
for ns in "${NSS[@]}"; do
  node_id=$((node_id + 1))
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -qw \
    net.ipv4.ip_forward=1 \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0 \
    net.vrf.strict_mode=1
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010
  ip -n "$ns" link set vrf-c10 up
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1010
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
  ip -n "$ns" link add svc10 type dummy
  ip -n "$ns" link set svc10 master vrf-c10 up
  ip -n "$ns" addr add "fd7e:7e00:${node_id}::1/128" dev sr0 nodad
  ip -n "$ns" addr add "10.99.${node_id}.1/24" dev svc10
  ip -n "$ns" sr tunsrc set "fd7e:7e00:${node_id}::1"
  ip -n "$ns" -6 route replace "fd7e:7e00:${node_id}::/48" \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n "$ns" -6 route replace "fd7e:7e00:${node_id}:d010::/64" \
    encap seg6local action End.DT4 vrftable 1010 dev vrf-c10 proto 4
done

umask 077

# add_wg_link <ns1> <ns2> <tag> <family 4|6> <subnet> <wg mtu> <port> <delay 1->2 ms> <delay 2->1 ms>
# Underlay veth: u-<tag>, WireGuard: wg-<tag> (same names on both ends), inner 10.98.<subnet>.{1,2}.
add_wg_link() {
  local n1="$1" n2="$2" tag="$3" fam="$4" sub="$5" mtu="$6" port="$7" d12="$8" d21="$9"
  local u="u-${tag}" w="wg-${tag}" e1 e2 k1 k2 p1 p2 ns
  # Both ends are created inside the lab netns, so the root netns never sees them.
  ip link add "$u" netns "$n1" type veth peer name "$u" netns "$n2"
  ip -n "$n1" link set "$u" up
  ip -n "$n2" link set "$u" up
  if [[ "$fam" == 4 ]]; then
    ip -n "$n1" addr add "198.51.100.$((port % 50 * 4 + 1))/30" dev "$u"
    ip -n "$n2" addr add "198.51.100.$((port % 50 * 4 + 2))/30" dev "$u"
    e1="198.51.100.$((port % 50 * 4 + 1))"
    e2="198.51.100.$((port % 50 * 4 + 2))"
  else
    ip -n "$n1" addr add "2001:db8:${sub}::1/64" dev "$u" nodad
    ip -n "$n2" addr add "2001:db8:${sub}::2/64" dev "$u" nodad
    e1="[2001:db8:${sub}::1]"
    e2="[2001:db8:${sub}::2]"
  fi
  tc -n "$n1" qdisc add dev "$u" root netem delay "${d12}ms"
  tc -n "$n2" qdisc add dev "$u" root netem delay "${d21}ms"

  k1="$(wg genkey)"; p1="$(wg pubkey <<<"$k1")"
  k2="$(wg genkey)"; p2="$(wg pubkey <<<"$k2")"
  for ns in "$n1" "$n2"; do
    ip -n "$ns" link add "$w" type wireguard
    ip -n "$ns" link set "$w" mtu "$mtu" up
    ip netns exec "$ns" sysctl -qw "net.ipv6.conf.${w}.seg6_enabled=1"
  done
  ip netns exec "$n1" wg setconf "$w" /dev/stdin <<EOF
[Interface]
PrivateKey = ${k1}
ListenPort = ${port}
[Peer]
PublicKey = ${p2}
Endpoint = ${e2}:${port}
AllowedIPs = 0.0.0.0/0, ::/0
EOF
  ip netns exec "$n2" wg setconf "$w" /dev/stdin <<EOF
[Interface]
PrivateKey = ${k2}
ListenPort = ${port}
[Peer]
PublicKey = ${p1}
Endpoint = ${e1}:${port}
AllowedIPs = 0.0.0.0/0, ::/0
EOF
  ip -n "$n1" addr add "10.98.${sub}.1/30" dev "$w"
  ip -n "$n2" addr add "10.98.${sub}.2/30" dev "$w"
  ip netns exec "$n1" ping -c 3 -i 0.2 -W 2 "10.98.${sub}.2" >/dev/null \
    || fail "WireGuard ${w} did not come up"
}

#           ns1     ns2     tag  fam sub mtu  port  1->2 2->1
add_wg_link "$NS_A" "$NS_B" ab6  6   212 1420 51961 30   30
add_wg_link "$NS_A" "$NS_B" ab4  4   12  1420 51962 5    5
add_wg_link "$NS_B" "$NS_C" bc4  4   23  1420 51963 40   5
add_wg_link "$NS_B" "$NS_C" bc6  6   223 1400 51964 50   40
add_wg_link "$NS_A" "$NS_C" ac4  4   13  1420 51965 25   25

# proto 4 fallback locators always point at the PRIMARY transport of each adjacency.
add_fallback() {
  ip -n "$1" -6 route add "fd7e:7e00:$2::/48" dev "$3" proto 4 metric 1024
  ip -n "$1" -6 route add "fd7e:7e0f:$2::/48" dev "$3" proto 4 metric 1024
}
FALLBACKS=(
  "$NS_A 2 wg-ab6" "$NS_A 3 wg-ac4"
  "$NS_B 1 wg-ab6" "$NS_B 3 wg-bc4"
  "$NS_C 1 wg-ac4" "$NS_C 2 wg-bc4"
)
for f in "${FALLBACKS[@]}"; do
  read -r f_ns f_peer f_dev <<<"$f"
  add_fallback "$f_ns" "$f_peer" "$f_dev"
done

PSK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

write_node() {
  local id="$1" ns="$2" port="$3"
  cat > "${TMP_DIR}/n${id}.toml" <<EOF
execution_mode = "apply"
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010
hysteresis_abs_ms = 3.0
hysteresis_rtt_pct = 0.08
confirm_ticks = 2
min_hold_s = 3
max_hold_s = 12
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = true

[probe]
node_id = ${id}
node_name = "node-${id}"
netns = "${ns}"
probe_port = 52010
metrics_bind = "127.0.0.1:${port}"
psk_hex = "${PSK}"
probe_interval_ms = 50
mtu_interval_s = 10
lsa_interval_s = 1
lsa_ttl_s = 10
EOF
}

# add_adj <id> <peer> <iface> <underlay> <mtu> <local> <remote> [<iface2> <underlay2> <mtu2> <local2> <remote2>]
add_adj() {
  cat >> "${TMP_DIR}/n$1.toml" <<EOF

[[probe.adjacencies]]
peer_id = $2
peer_name = "node-$2"
iface = "$3"
underlay = "$4"
configured_mtu = $5
local_addr = "$6"
remote_addr = "$7"
capacity_mbps = 1000.0
EOF
  if [[ $# -gt 7 ]]; then
    cat >> "${TMP_DIR}/n$1.toml" <<EOF
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "alt"
iface = "$8"
underlay = "$9"
configured_mtu = ${10}
local_addr = "${11}"
remote_addr = "${12}"
EOF
  fi
}

add_policy() {
  cat >> "${TMP_DIR}/n$1.toml" <<EOF

[[policies]]
name = "to-$2-c10"
endpoint = $2
color = 10
objective = "min-latency"
dst_prefix = "10.99.$2.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF
}

write_node 1 "$NS_A" "$PORT_A"
add_adj 1 2 wg-ab6 ipv6 1420 10.98.212.1 10.98.212.2 wg-ab4 ipv4 1420 10.98.12.1 10.98.12.2
add_adj 1 3 wg-ac4 ipv4 1420 10.98.13.1 10.98.13.2
add_policy 1 3

write_node 2 "$NS_B" "$PORT_B"
add_adj 2 1 wg-ab6 ipv6 1420 10.98.212.2 10.98.212.1 wg-ab4 ipv4 1420 10.98.12.2 10.98.12.1
add_adj 2 3 wg-bc4 ipv4 1420 10.98.23.1 10.98.23.2 wg-bc6 ipv6 1400 10.98.223.1 10.98.223.2

write_node 3 "$NS_C" "$PORT_C"
add_adj 3 2 wg-bc4 ipv4 1420 10.98.23.2 10.98.23.1 wg-bc6 ipv6 1400 10.98.223.2 10.98.223.1
add_adj 3 1 wg-ac4 ipv4 1420 10.98.13.2 10.98.13.1
add_policy 3 1

for i in 1 2 3; do
  "$VEERD_BIN" --config "${TMP_DIR}/n${i}.toml" >"${TMP_DIR}/n${i}.log" 2>&1 &
  PIDS+=("$!")
done

# The device the kernel really uses towards a peer's uSID locator.
egress_dev() {
  ip -n "$1" -6 route get "fd7e:7e00:$2::1" | sed -nE 's/.* dev ([^ ]+).*/\1/p' | head -n1
}

# path_is <api port> <hops, e.g. 1,2,3> <inner mtu>
path_is() {
  python3 - "$@" <<'PY' 2>/dev/null
import json, sys, urllib.request
port, hops, mtu = sys.argv[1], [int(h) for h in sys.argv[2].split(",")], int(sys.argv[3])
p = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/paths", timeout=1).read())[0]
ok = p["in_sync"] and p["active_hops"] == hops and p["inner_mtu"] == mtu
sys.exit(0 if ok else 1)
PY
}

# state_is <A hops> <A inner mtu> <B->C device>; every other choice is the same in all phases.
state_is() {
  path_is "$PORT_A" "$1" "$2" \
    && path_is "$PORT_C" 3,2,1 1360 \
    && [[ "$(egress_dev "$NS_A" 2)" == wg-ab4 ]] \
    && [[ "$(egress_dev "$NS_B" 1)" == wg-ab4 ]] \
    && [[ "$(egress_dev "$NS_B" 3)" == "$3" ]] \
    && [[ "$(egress_dev "$NS_C" 2)" == wg-bc4 ]]
}

wait_state() {
  local label="$1" limit="$2" start="$SECONDS"
  shift 2
  until state_is "$@"; do
    if (( SECONDS - start >= limit )); then
      fail "$label: expected A path [$1], inner MTU $2, B->C on $3 within ${limit}s"
    fi
    sleep 0.5
  done
  echo "$label: converged in $((SECONDS - start)) s"
}

tx_bytes() {
  ip netns exec "$1" cat "/sys/class/net/$2/statistics/tx_bytes"
}

# Sends 80 pings of 1000 B from A to C and stores the underlay TX byte deltas in D[] and min RTT.
declare -A D
RTT_MIN=0
measure() {
  local k out
  local -A before
  local keys=("A:u-ab4" "A:u-ab6" "A:u-ac4" "B:u-bc4" "B:u-bc6" "B:u-ab4" "B:u-ab6" "C:u-bc4" "C:u-bc6" "C:u-ac4")
  declare -A ns_of=([A]="$NS_A" [B]="$NS_B" [C]="$NS_C")
  for k in "${keys[@]}"; do before[$k]="$(tx_bytes "${ns_of[${k%%:*}]}" "${k#*:}")"; done
  out="$(ip netns exec "$NS_A" ping -I vrf-c10 -c 80 -i 0.01 -W 2 -s 1000 10.99.3.1)" \
    || fail "A->C ping failed: $out"
  for k in "${keys[@]}"; do D[$k]=$(( $(tx_bytes "${ns_of[${k%%:*}]}" "${k#*:}") - before[$k] )); done
  RTT_MIN="$(sed -nE 's#^rtt [^=]*= ([0-9]+)\..*#\1#p' <<<"$out")"
  [[ -n "$RTT_MIN" ]] || fail "cannot parse ping RTT: $out"
  for k in "${keys[@]}"; do printf '  %s=%s' "$k" "${D[$k]}"; done
  printf '  rtt_min=%sms\n' "$RTT_MIN"
}

# 80 echo packets are about 90,000 B on the wire. Probes, LSAs and MTU probes are the only other traffic.
expect_data() { local k; for k in "$@"; do (( D[$k] > 80000 )) || fail "no A<->C data on $k (${D[$k]} B)"; done; }
expect_idle() { local k; for k in "$@"; do (( D[$k] < 40000 )) || fail "unexpected A<->C data on $k (${D[$k]} B)"; done; }

echo "=== [MR-1] Control: IPv6 on B->C is slow, so A must prefer the direct IPv4 link ==="
wait_state "MR-1" 45 1,3 1380 wg-bc4
measure
expect_data A:u-ac4 C:u-bc4 B:u-ab4
expect_idle A:u-ab4 A:u-ab6 B:u-bc4 B:u-bc6 C:u-ac4 C:u-bc6 B:u-ab6
(( RTT_MIN >= 34 )) || fail "MR-1 RTT ${RTT_MIN} ms is below the 25 + 10 ms the netem delays allow"
echo "PASS [MR-1]: A->C direct (25 ms) while the 45 ms relay is rejected."

echo "=== [MR-2] Only the IPv6 underlay of remote segment B->C improves (50 -> 5 ms) ==="
tc -n "$NS_B" qdisc replace dev u-bc6 root netem delay 5ms
wait_state "MR-2" 45 1,2,3 1360 wg-bc6
echo "PASS [MR-2]: B->C moved to IPv6 and A moved from [1,3] to [1,2,3]."

echo "=== [MR-3] One path, two underlay protocols: A->B on IPv4, B->C on IPv6, return all IPv4 ==="
measure
expect_data A:u-ab4 B:u-bc6 C:u-bc4 B:u-ab4
expect_idle A:u-ab6 A:u-ac4 B:u-bc4 C:u-bc6 C:u-ac4 B:u-ab6
(( RTT_MIN >= 19 && RTT_MIN < 30 )) || fail "MR-3 RTT ${RTT_MIN} ms, expected about 20 ms"
# 1360 B passes and 1361 B fails although A's own first segment could carry 1380 B.
ip netns exec "$NS_A" ping -I vrf-c10 -M do -c 3 -i 0.05 -W 2 -s 1332 10.99.3.1 >/dev/null \
  || fail "1360 B DF packet did not cross the mixed path"
if ip netns exec "$NS_A" ping -I vrf-c10 -M do -c 2 -W 1 -s 1333 10.99.3.1 >/dev/null 2>&1; then
  fail "1361 B DF packet crossed a path whose inner MTU is 1360"
fi
echo "PASS [MR-3]: per-segment protocol split, RTT and 1360/1361 B DF boundary verified."

echo "=== [MR-4] B loses IPv6 towards C while A->C traffic is flowing ==="
ip netns exec "$NS_A" ping -I vrf-c10 -c 500 -i 0.02 -W 2 10.99.3.1 > "${TMP_DIR}/failover.ping" 2>&1 &
PING_PID=$!
sleep 1
ip -n "$NS_B" link set wg-bc6 down
wait_state "MR-4" 30 1,3 1380 wg-bc4
wait "$PING_PID" || true
rx="$(sed -nE 's/.* ([0-9]+) received.*/\1/p' "${TMP_DIR}/failover.ping")"
[[ -n "$rx" ]] || fail "cannot parse failover ping: $(tail -n 3 "${TMP_DIR}/failover.ping")"
lost=$((500 - rx))
echo "MR-4: lost ${lost}/500 packets at 20 ms spacing (about $((lost * 20)) ms)"
(( lost <= 75 )) || fail "failover lost ${lost}/500 packets (> 75, about 1.5 s)"
measure
expect_data A:u-ac4 C:u-bc4 B:u-ab4
expect_idle A:u-ab4 B:u-bc4 B:u-bc6
echo "PASS [MR-4]: B->C fell back to IPv4 and A returned to the direct link."

echo "=== [MR-5] IPv6 returns on B->C ==="
ip -n "$NS_B" link set wg-bc6 up
wait_state "MR-5" 60 1,2,3 1360 wg-bc6
measure
expect_data A:u-ab4 B:u-bc6 C:u-bc4 B:u-ab4
expect_idle A:u-ac4 B:u-bc4
echo "PASS [MR-5]: mixed IPv4/IPv6 path restored."

echo "=== [MR-6] --rollback cleanliness on all nodes & zero root-netns contamination ==="
stop_daemons
for i in 1 2 3; do
  "$VEERD_BIN" --config "${TMP_DIR}/n${i}.toml" --rollback
done
for ns in "${NSS[@]}"; do
  left="$( { ip -n "$ns" -4 route show table all proto 199
             ip -n "$ns" -6 route show table all proto 199
             ip -n "$ns" nexthop show proto 199; } )"
  [[ -z "$left" ]] || fail "residual proto 199 state in $ns: $left"
done
for f in "${FALLBACKS[@]}"; do
  read -r f_ns f_peer f_dev <<<"$f"
  [[ "$(egress_dev "$f_ns" "$f_peer")" == "$f_dev" ]] \
    || fail "$f_ns does not reach node $f_peer over its primary $f_dev after rollback"
done

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
echo "ALL_MIXED_TRANSPORT_RELAY_TESTS_PASSED"
