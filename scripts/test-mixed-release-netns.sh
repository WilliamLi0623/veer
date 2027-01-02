#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# A mesh with one node on the published v0.8.1 veerd and the others on the candidate:
#   Lab A (2 nodes over a WireGuard pair, srv6-lab-mixpq-{1,2}): veer-pqk/1 rotates and both ends hold
#          the same non-zero PSK, once with v0.8.1 as the responder and once as the initiator.
#   Lab B (3 nodes, srv6-lab-mix-{1,2,3}, node 2 on v0.8.1): every node reaches veer/v3 and sees all
#          six edges; Color 10 routes 1<->3 transit the v0.8.1 node; Flex-Algo 128 does the same; VRF
#          and Flex traffic pass.
#   Both labs are then watched for 60 s: no edge down or missing, and no change of wire epoch.
# SBFD_CASES=base of test-sbfd-bidir-cut-netns.sh covers S-BFD against v0.8.1.
#
# Needs VEERD_BIN, VEERCTL_BIN and VEERD_V081_BIN (scripts/ci/fetch-veerd-release.sh v0.8.1 <dir>).
# Without VEERD_V081_BIN the script prints SKIP; REQUIRE_V081=1 fails instead.
set -euo pipefail

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-./target/ci-fast/veerctl}"
VEERD_V081_BIN="${VEERD_V081_BIN:-}"

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }
if [[ -z "$VEERD_V081_BIN" || ! -x "$VEERD_V081_BIN" ]]; then
  if [[ "${REQUIRE_V081:-0}" == "1" ]]; then
    echo "FAIL [mixed-v081] VEERD_V081_BIN not set or not executable, and REQUIRE_V081=1" >&2
    exit 1
  fi
  echo "SKIP [mixed-v081] VEERD_V081_BIN not set or not executable"
  echo "MIXED_RELEASE_NETNS = SKIP (1 skipped)"
  exit 0
fi
[[ "$("$VEERD_V081_BIN" --version)" == *0.8.1* ]] || { echo "ERROR: $VEERD_V081_BIN is not v0.8.1" >&2; exit 1; }
if cmp -s "$VEERD_V081_BIN" "$VEERD_BIN"; then
  echo "ERROR: $VEERD_V081_BIN is the candidate binary, not the release" >&2
  exit 1
fi
for b in "$VEERD_BIN" "$VEERCTL_BIN"; do
  [[ -x "$b" ]] || { echo "ERROR: missing executable '$b'" >&2; exit 1; }
done
for tool in ip tc wg curl python3 ping; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: missing required tool '$tool'" >&2; exit 1; }
done

umask 077
WORK="$(mktemp -d /tmp/veer-mixed.XXXXXX)"
PQ_NS=(srv6-lab-mixpq-1 srv6-lab-mixpq-2)
NS=(srv6-lab-mix-1 srv6-lab-mix-2 srv6-lab-mix-3)
declare -A PIDS=()

stop_node() { # <key>
  local p="${PIDS[$1]:-}"
  [[ -n "$p" ]] || return 0
  kill "$p" 2>/dev/null || true
  wait "$p" 2>/dev/null || true
  unset "PIDS[$1]"
}
del_netns() {
  local ns
  for ns in "${PQ_NS[@]}" "${NS[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
}
cleanup() {
  local k
  for k in "${!PIDS[@]}"; do stop_node "$k"; done
  del_netns
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  local f
  echo "FAIL [mixed-v081] $*" >&2
  for f in "$WORK"/*.log; do
    [[ -f "$f" ]] || continue
    echo "--- ${f##*/} (tail) ---" >&2
    tail -n 20 "$f" >&2 || true
  done
  exit 1
}

snapshot_root() {
  {
    ip -4 route show table all | sed -E '/(^| )dev tailscale0( |$)/d'
    ip -6 route show table all | sed -E '/(^| )dev tailscale0( |$)/d; s/ expires [0-9]+sec//g'
    ip -4 rule show
    ip -6 rule show
  } 2>/dev/null | sort > "$1"
}
modprobe vrf 2>/dev/null || true
modprobe wireguard 2>/dev/null || true
modprobe dummy 2>/dev/null || true # before the snapshot: loading it can add dummy0 to the root netns
del_netns
snapshot_root "${WORK}/root.before"

metric() { # <port> <metric>: the value, or NA
  local v
  v="$(curl -sf --max-time 2 "http://127.0.0.1:$1/metrics" 2>/dev/null | awk -v p="$2" '$1 == p && !n++ {print $2}')" || true
  echo "${v:-NA}"
}
wait_for() { # <seconds> <what> <command...>
  local end=$((SECONDS + $1)) what="$2"
  shift 2
  while ((SECONDS <= end)); do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  fail "not reached in time: ${what}"
}
at_least() { # <port> <metric> <value>
  local v
  v="$(metric "$1" "$2")"
  [[ "$v" =~ ^[0-9]+$ ]] && ((v >= $3))
}
# The graph of the node on <port> holds exactly <n> edges, none of them down.
edges_up() { # <port> <n>
  curl -sf --max-time 2 "http://127.0.0.1:$1/v1/graph" | python3 -c '
import json, sys
e = json.load(sys.stdin)["edges"]
sys.exit(0 if len(e) == int(sys.argv[1]) and not any(x["link_down"] for x in e) else 1)' "$2"
}
on_v3() { [[ "$(metric "$1" 'te_wire_epoch{epoch="v3"}')" == "1" ]]; }

# --- identity -------------------------------------------------------------------------------
ADMIN_PK="$("$VEERCTL_BIN" mesh keygen --out "${WORK}/admin.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
{
  printf 'generation = 1\nadmin_sig = ""\n'
  for n in 1 2 3; do
    pk="$("$VEERCTL_BIN" mesh keygen --out "${WORK}/n${n}.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
    printf '[[nodes]]\nnode_id = %s\ned25519_pk = "%s"\nroles = ["node"]\nrevoked = false\n' "$n" "$pk"
  done
} > "${WORK}/registry.unsigned.toml"
"$VEERCTL_BIN" mesh sign-registry --admin-key "${WORK}/admin.key" \
  --in "${WORK}/registry.unsigned.toml" --out "${WORK}/registry.toml" >/dev/null
PSK_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

identity_cfg() { # <file stem> <node id>
  cat <<EOF
[identity]
mode = "enforce"
wire_epoch = "auto"
mesh_admin_pk = "${ADMIN_PK}"
node_key_path = "${WORK}/n$2.key"
registry_path = "${WORK}/registry.toml"
registry_state_path = "${WORK}/$1.reg"
EOF
}

# --- lab A: PQK over a WireGuard pair -------------------------------------------------------
for ns in "${PQ_NS[@]}"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip -n "$ns" link add vrf-te type vrf table 100
  ip -n "$ns" link set vrf-te up
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
done
ip -n "${PQ_NS[0]}" link add veth-u type veth peer name veth-u netns "${PQ_NS[1]}"
for i in 1 2; do
  ip -n "${PQ_NS[i - 1]}" addr add "198.51.100.${i}/30" dev veth-u
  ip -n "${PQ_NS[i - 1]}" link set veth-u up
  wg genkey > "${WORK}/wg${i}.key"
  wg pubkey < "${WORK}/wg${i}.key" > "${WORK}/wg${i}.pub"
done
for i in 1 2; do
  j=$((3 - i))
  ns="${PQ_NS[i - 1]}"
  ip -n "$ns" link add wg0 type wireguard
  ip -n "$ns" addr add "10.219.1.${i}/30" dev wg0
  printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.%s:%s\nAllowedIPs = 10.219.1.0/30\n' \
    "$(cat "${WORK}/wg${i}.key")" $((51940 + i)) "$(cat "${WORK}/wg${j}.pub")" "$j" $((51940 + j)) \
    | ip netns exec "$ns" wg setconf wg0 /dev/stdin
  ip -n "$ns" link set wg0 up
  {
    printf 'manage_locator_routes = false\nmanage_fwmark_rules = false\nroute_proto = 199\n'
    printf 'wg_write_enabled = true\nwg_pq_psk_enabled = true\nwg_pq_port = 52040\n'
    identity_cfg "pq${i}" "$i"
    cat <<EOF
[probe]
node_id = ${i}
node_name = "pq${i}"
netns = "${ns}"
metrics_bind = "127.0.0.1:$((19490 + i))"
probe_interval_ms = 500
lsa_ttl_s = 3
psk_hex = "${PSK_HEX}"
[[probe.adjacencies]]
peer_id = ${j}
peer_name = "pq${j}"
iface = "wg0"
local_addr = "10.219.1.${i}"
remote_addr = "10.219.1.${j}"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "$(cat "${WORK}/wg${j}.pub")"
EOF
  } > "${WORK}/pq${i}.toml"
done

start_pq() { # <binary of node 1> <binary of node 2>
  stop_node pq1
  stop_node pq2
  "$1" --config "${WORK}/pq1.toml" > "${WORK}/pq1.log" 2>&1 &
  PIDS[pq1]=$!
  "$2" --config "${WORK}/pq2.toml" > "${WORK}/pq2.log" 2>&1 &
  PIDS[pq2]=$!
}
# A hash of the PSK installed on wg0, or "ZERO"; the key itself is never printed.
psk_tag() { # <netns>
  ip netns exec "$1" wg show wg0 preshared-keys \
    | awk '{print $2}' | { read -r k || k=""; [[ -z "$k" || "$k" == "(none)" ]] && echo ZERO || printf '%s' "$k" | sha256sum | cut -c1-16; }
}
PSK_TAG=""
same_new_psk() { # <previous tag>
  local a b
  a="$(psk_tag "${PQ_NS[0]}")"
  b="$(psk_tag "${PQ_NS[1]}")"
  [[ "$a" != ZERO && "$a" == "$b" && "$a" != "$1" ]] || return 1
  PSK_TAG="$a"
}
check_pqk() { # <label>
  local port
  ip netns exec "${PQ_NS[0]}" ping -c 1 -W 5 10.219.1.2 >/dev/null || fail "$1: no ping over wg0"
  for port in 19491 19492; do
    wait_for 30 "$1: a rotation on ${port}" at_least "$port" 'te_wg_pq_rotations_total{result="ok"}' 1
    wait_for 10 "$1: PQ state on ${port}" at_least "$port" 'te_wg_pq_psk_state{state="pq"}' 1
    wait_for 15 "$1: PQ pair-MAC on ${port}" at_least "$port" 'te_identity_pair_mac_total{key="pq_cur"}' 1
    wait_for 10 "$1: all edges on ${port}" edges_up "$port" 2
    [[ "$(metric "$port" 'te_identity_verify_total{result="bad_sig"}')" == "0" ]] || fail "$1: bad_sig on ${port}"
  done
  wait_for 10 "$1: both ends on one new non-zero PSK" same_new_psk "$PSK_TAG"
  ip netns exec "${PQ_NS[0]}" ping -c 3 -i 0.2 -W 2 10.219.1.2 >/dev/null || fail "$1: no ping after the PSK was installed"
  echo "  PASS [$1]: rotation completed, both ends hold PSK ${PSK_TAG}"
}

echo "=== [MIX-PQ] v0.8.1 as responder (node 2), then as initiator (node 1) ==="
start_pq "$VEERD_BIN" "$VEERD_V081_BIN"
check_pqk "pqk, v0.8.1 responder"
start_pq "$VEERD_V081_BIN" "$VEERD_BIN"
check_pqk "pqk, v0.8.1 initiator"

# --- lab B: v3, Color 10 and Flex-Algo with node 2 on v0.8.1 --------------------------------
for n in 1 2 3; do
  ns="${NS[n - 1]}"
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -q -w net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1030
  ip -n "$ns" link set vrf-c10 up
  ip netns exec "$ns" sysctl -q -w net.vrf.strict_mode=1
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1030
  ip -n "$ns" -6 route replace "fd7e:7e00:${n}::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n "$ns" addr add "fd7e:7e00:${n}::1/128" dev sr0
  ip -n "$ns" sr tunsrc set "fd7e:7e00:${n}::1"
  ip -n "$ns" -6 route replace "fd7e:7e00:${n}:d010::/64" encap seg6local action End.DT4 vrftable 1030 dev vrf-c10
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
  ip -n "$ns" -6 addr add "fd7e:7e80:${n}::1/128" dev lo
  ip -n "$ns" link add svc10 type dummy
  ip -n "$ns" link set svc10 master vrf-c10 up
  ip -n "$ns" addr add "10.99.${n}.1/24" dev svc10
done

# Links a:b:one-way ms. 1-3 is slow, so 1<->3 belongs on the path through node 2.
LINKS=("1:2:5" "2:3:5" "1:3:40")
for spec in "${LINKS[@]}"; do
  IFS=: read -r a b ms <<< "$spec"
  va="v${a}${b}" vb="v${b}${a}" na="${NS[a - 1]}" nb="${NS[b - 1]}"
  ip -n "$na" link add "$va" type veth peer name "$vb" netns "$nb"
  ip -n "$na" addr add "10.98.${a}${b}.1/30" dev "$va"
  ip -n "$nb" addr add "10.98.${a}${b}.2/30" dev "$vb"
  ip -n "$na" -6 addr add "fd7e:98:${a}${b}::1/64" nodad dev "$va"
  ip -n "$nb" -6 addr add "fd7e:98:${a}${b}::2/64" nodad dev "$vb"
  ip -n "$na" link set "$va" up
  ip -n "$nb" link set "$vb" up
  ip netns exec "$na" sysctl -q -w "net.ipv6.conf.${va}.seg6_enabled=1"
  ip netns exec "$nb" sysctl -q -w "net.ipv6.conf.${vb}.seg6_enabled=1"
  ip -n "$na" -6 route replace "fd7e:7e00:${b}::/48" via "fd7e:98:${a}${b}::2" dev "$va" metric 1024 proto 4
  ip -n "$nb" -6 route replace "fd7e:7e00:${a}::/48" via "fd7e:98:${a}${b}::1" dev "$vb" metric 1024 proto 4
  tc -n "$na" qdisc add dev "$va" root netem delay "${ms}ms"
  tc -n "$nb" qdisc add dev "$vb" root netem delay "${ms}ms"
done

for n in 1 2 3; do
  {
    cat <<EOF
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 53264
manage_locator_routes = false
min_hold_s = 2

[[flex_algos]]
algo = 128
priority = 128
metric = "quantized-baseline-delay"
exclude_any_affinity = 0
cycle_epsilon_ms = 0.1
usid_slot_budget = 5
plr_hold_s = 10
ula_prefix = "fd7e:7e80"
route_proto = 201
table_id = 1601
EOF
    for p in 1 2 3; do
      [[ "$p" == "$n" ]] && continue
      printf '\n[[policies]]\nname = "to%s"\nendpoint = %s\ncolor = 10\nobjective = "min-latency"\n' "$p" "$p"
      printf 'dst_prefix = "10.99.%s.0/24"\ntable_id = 1030\n' "$p"
    done
    echo
    identity_cfg "n${n}" "$n"
    cat <<EOF

[probe]
node_id = ${n}
node_name = "mix${n}"
netns = "${NS[n - 1]}"
metrics_bind = "127.0.0.1:$((19480 + n))"
probe_interval_ms = 100
lsa_interval_s = 1
lsa_ttl_s = 3
allow_nonzero_nf_hooks = true
psk_hex = "${PSK_HEX}"
EOF
    for spec in "${LINKS[@]}"; do
      IFS=: read -r a b _ <<< "$spec"
      if [[ "$a" == "$n" ]]; then
        peer=$b l=1 r=2
      elif [[ "$b" == "$n" ]]; then
        peer=$a l=2 r=1
      else
        continue
      fi
      cat <<EOF

[[probe.adjacencies]]
peer_id = ${peer}
peer_name = "mix${peer}"
iface = "v${n}${peer}"
local_addr = "10.98.${a}${b}.${l}"
remote_addr = "10.98.${a}${b}.${r}"
local_addr6 = "fd7e:98:${a}${b}::${l}"
remote_addr6 = "fd7e:98:${a}${b}::${r}"
configured_mtu = 1420
capacity_mbps = 1000.0
EOF
    done
  } > "${WORK}/n${n}.toml"
done

echo "=== [MIX] 3 nodes, node 2 on v0.8.1 ==="
for n in 1 2 3; do
  bin="$VEERD_BIN"
  [[ "$n" == 2 ]] && bin="$VEERD_V081_BIN"
  "$bin" --config "${WORK}/n${n}.toml" > "${WORK}/n${n}.log" 2>&1 &
  PIDS[n${n}]=$!
done

for port in 19481 19482 19483; do
  wait_for 40 "veer/v3 on ${port}" on_v3 "$port"
  wait_for 20 "six edges up on ${port}" edges_up "$port" 6
  wait_for 10 "verified frames on ${port}" at_least "$port" 'te_identity_verify_total{result="ok"}' 1
done
echo "  PASS [graph]: all three on veer/v3 with six edges up"

# <node> <destination node> <SID or text the route must hold>
has_route() { [[ "$(ip -n "${NS[$1 - 1]}" route show table 1030 "10.99.$2.0/24")" == *"$3"* ]]; }
check_routes() {
  has_route 1 3 fd7e:7e00:2:3:d010:: && has_route 3 1 fd7e:7e00:2:1:d010:: \
    && has_route 2 1 fd7e:7e00:1:d010:: && has_route 2 3 fd7e:7e00:3:d010::
}
flex_ready() { # <port>
  curl -sf --max-time 2 "http://127.0.0.1:$1/v1/flex" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d and sorted(d[0]["participants"]) == [1, 2, 3] else 1)'
}
# Flex 1 <-> 3 leaves through node 2.
# Pipe into `grep >/dev/null`, not `grep -q`: see test-flex-tilfa-netns.sh.
check_flex_routes() {
  ip -n "${NS[0]}" -6 route show table 1601 | grep "^fd7e:7e80:3::/48 .*dev v12 " >/dev/null \
    && ip -n "${NS[2]}" -6 route show table 1601 | grep "^fd7e:7e80:1::/48 .*dev v32 " >/dev/null
}
# ping exits 0 after a single reply; all five must come back.
ping_all() { # <ping command...>
  [[ "$("$@" -q -c 5 -i 0.2 -W 1 2>&1 || true)" == *" 5 received"* ]]
}
check_traffic() { # <label>
  local pair src dst
  for pair in 1:3 3:1 2:1 2:3; do
    src=${pair%:*} dst=${pair#*:}
    ping_all ip netns exec "${NS[src - 1]}" ip vrf exec vrf-c10 ping "10.99.${dst}.1" -I "10.99.${src}.1" \
      || fail "$1: VRF ping ${src} -> ${dst}"
    ping_all ip netns exec "${NS[src - 1]}" ping -6 "fd7e:7e80:${dst}::1" -I "fd7e:7e80:${src}::1" \
      || fail "$1: Flex ping ${src} -> ${dst}"
  done
  echo "  PASS [$1]: VRF and Flex pings 1<->3, 2->1 and 2->3"
}

for port in 19481 19482 19483; do
  wait_for 30 "Flex-Algo 128 participants on ${port}" flex_ready "$port"
done
wait_for 30 "Color 10 routes, 1<->3 through node 2" check_routes
wait_for 30 "Flex routes, 1<->3 through node 2" check_flex_routes
echo "  PASS [routes]: Color 10 and Flex-Algo 128 routes installed"
check_traffic "traffic"

echo "=== [MIX] 60 s: no edge down or missing, no change of wire epoch ==="
end=$((SECONDS + 60))
samples=0
while ((SECONDS < end)); do
  for spec in 19481:6 19482:6 19483:6 19491:2 19492:2; do
    port=${spec%:*}
    edges_up "$port" "${spec#*:}" || fail "edge down or missing on ${port} after ${samples} samples"
    on_v3 "$port" || fail "port ${port} left veer/v3"
  done
  samples=$((samples + 1))
  sleep 1
done
((samples >= 20)) || fail "only ${samples} samples in 60 s"
for port in 19481 19482 19483 19491 19492; do
  [[ "$(metric "$port" 'te_identity_verify_total{result="bad_sig"}')" == "0" ]] || fail "bad_sig on ${port}"
done
check_routes || fail "a Color 10 route changed during the window"
check_flex_routes || fail "a Flex route changed during the window"
check_traffic "traffic after 60 s"
echo "  PASS [quiet]: ${samples} samples"

for k in "${!PIDS[@]}"; do stop_node "$k"; done
del_netns
snapshot_root "${WORK}/root.after"
diff -u "${WORK}/root.before" "${WORK}/root.after" || fail "the root netns changed"
echo "MIXED_RELEASE_NETNS = PASS (0 skipped)"
