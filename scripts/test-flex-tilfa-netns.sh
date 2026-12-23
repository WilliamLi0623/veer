#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Daemon-driven 6-node isolated netns verification for Stage 6B Flex-Algo & Asymmetric TI-LFA.
# Nodes 1..5 participate in Flex-Algo 128 (proto 201, table 1601, fd7e:7e80::/32).
# Node 6 advertises a mismatched FAD digest and must hit RTN_UNREACHABLE (100% loss, 0 Algo 0 leak).
# Safe to run on Linux 6.12+/7.0+: all netns are temporary (srv6-lab-fa1..fa6) and cleaned up on EXIT.

set -euo pipefail
# Pipe `ip ... show` into `grep PATTERN >/dev/null`, not `grep -q`: -q exits on the first match, and if `ip`
# is still writing it dies of SIGPIPE, which pipefail + errexit turn into a random exit 141.

AGENT_BIN="${AGENT_BIN:-./target/x86_64-unknown-linux-musl/release/veerd}"
WORK_DIR="$(mktemp -d /tmp/veer-flex-tilfa.XXXXXX)"
PSK_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
PIDS=()

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  for i in 1 2 3 4 5 6; do
    if [[ -f "${WORK_DIR}/n${i}.toml" && -x "$AGENT_BIN" ]]; then
      "$AGENT_BIN" --config "${WORK_DIR}/n${i}.toml" --rollback >/dev/null 2>&1 || true
    fi
  done
  for i in 1 2 3 4 5 6; do
    ip netns del "srv6-lab-fa${i}" 2>/dev/null || true
  done
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

if [[ ! -x "$AGENT_BIN" ]]; then
  echo "ERROR: AGENT_BIN '$AGENT_BIN' not executable (build static musl veerd first)." >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root to manage isolated netns." >&2
  exit 1
fi

# Create 6 isolated netns with lo, sr0 dummy, and sysctls.
for i in 1 2 3 4 5 6; do
  ns="srv6-lab-fa${i}"
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.forwarding=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.seg6_enabled=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.seg6_enabled=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.sr0.seg6_enabled=1
  ip -n "$ns" -6 addr add "fd7e:7e80:${i}::1/128" dev lo
  ip -n "$ns" sr tunsrc set "fd7e:7e80:${i}::1"
done

# Topology links (a:b:delay_ms): ring 1-2-4-5-3-1 plus high-cost cross link 2-3 and spur 5-6.
# Weights ensure node 3's SPF to node 4 traverses 3->1->2->4 (6 ms < 30 ms), forcing a genuine
# 40 B SRv6 encap.red TI-LFA Protected repair (via PQ node 5) when fa1-2 fails.
LINKS=("1:2:2" "1:3:2" "2:3:40" "2:4:2" "3:5:15" "4:5:15" "5:6:5")
for spec in "${LINKS[@]}"; do
  IFS=: read -r a b dms <<< "$spec"
  if_a="fa${a}-${b}"
  if_b="fa${b}-${a}"
  ip link add "$if_a" mtu 1500 type veth peer name "$if_b" mtu 1500
  ip link set "$if_a" netns "srv6-lab-fa${a}"
  ip link set "$if_b" netns "srv6-lab-fa${b}"
  ip -n "srv6-lab-fa${a}" addr add "10.98.${a}${b}.1/30" dev "$if_a"
  ip -n "srv6-lab-fa${b}" addr add "10.98.${a}${b}.2/30" dev "$if_b"
  ip -n "srv6-lab-fa${a}" -6 addr add "fd7e:7e8f:${a}${b}::1/64" nodad dev "$if_a"
  ip -n "srv6-lab-fa${b}" -6 addr add "fd7e:7e8f:${a}${b}::2/64" nodad dev "$if_b"
  ip -n "srv6-lab-fa${a}" link set "$if_a" up
  ip -n "srv6-lab-fa${b}" link set "$if_b" up
  tc -n "srv6-lab-fa${a}" qdisc add dev "$if_a" root netem delay "${dms}ms"
  tc -n "srv6-lab-fa${b}" qdisc add dev "$if_b" root netem delay "${dms}ms"
  ip netns exec "srv6-lab-fa${a}" sysctl -qw "net.ipv6.conf.${if_a}.seg6_enabled=1"
  ip netns exec "srv6-lab-fa${b}" sysctl -qw "net.ipv6.conf.${if_b}.seg6_enabled=1"
done

write_cfg() {
  local id="$1"
  local excl_aff="$2"
  local prio="$3"
  local port=$((19280 + id))
  local cfg="${WORK_DIR}/n${id}.toml"
  cat >"$cfg" <<EOF
default_backend = "srv6-usid"
route_proto = 199
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 53264

[[flex_algos]]
algo = 128
priority = ${prio}
metric = "quantized-baseline-delay"
exclude_any_affinity = ${excl_aff}
cycle_epsilon_ms = 0.1
usid_slot_budget = 5
plr_hold_s = 10
ula_prefix = "fd7e:7e80"
route_proto = 201
table_id = 1601

[probe]
node_id = ${id}
node_name = "fa${id}"
netns = "srv6-lab-fa${id}"
probe_port = 52010
metrics_bind = "127.0.0.1:${port}"
psk_hex = "${PSK_HEX}"
probe_interval_ms = 100
lsa_interval_s = 1
lsa_ttl_s = 10
EOF
  for spec in "${LINKS[@]}"; do
    local a b _dms
    IFS=: read -r a b _dms <<< "$spec"
    if [[ "$a" == "$id" ]]; then
      cat >>"$cfg" <<EOF

[[probe.adjacencies]]
peer_id = ${b}
peer_name = "fa${b}"
iface = "fa${a}-${b}"
local_addr = "10.98.${a}${b}.1"
remote_addr = "10.98.${a}${b}.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0
local_addr6 = "fd7e:7e8f:${a}${b}::1"
remote_addr6 = "fd7e:7e8f:${a}${b}::2"
EOF
    elif [[ "$b" == "$id" ]]; then
      cat >>"$cfg" <<EOF

[[probe.adjacencies]]
peer_id = ${a}
peer_name = "fa${a}"
iface = "fa${b}-${a}"
local_addr = "10.98.${a}${b}.2"
remote_addr = "10.98.${a}${b}.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0
local_addr6 = "fd7e:7e8f:${a}${b}::2"
remote_addr6 = "fd7e:7e8f:${a}${b}::1"
EOF
    fi
  done
}

# Nodes 1..5 share identical FAD (priority 128); node 6 advertises a lower-priority mismatched FAD
# (priority 64) so nodes 1..5 win the RFC 9350 FAD election and node 6 is excluded.
for i in 1 2 3 4 5; do write_cfg "$i" 0 128; done
write_cfg 6 1 64

for i in 1 2 3 4 5 6; do
  "$AGENT_BIN" --config "${WORK_DIR}/n${i}.toml" >"${WORK_DIR}/n${i}.log" 2>&1 &
  PIDS+=("$!")
done

echo "[1/5] Waiting for Flex-Algo 128 convergence on nodes 1 and 4 (expect exact participants [1,2,3,4,5] + >=4 TI-LFA repairs)..."
converged=0
for _ in $(seq 1 30); do
  ok1="$(curl -sf http://127.0.0.1:19281/v1/flex | python3 -c 'import json,sys; d=json.load(sys.stdin); ok=bool(d and sorted(d[0]["participants"]) == [1,2,3,4,5] and (d[0]["repairs_direct_lfa"] + d[0]["repairs_protected"]) >= 4); print("OK" if ok else "WAIT")' 2>/dev/null || echo WAIT)"
  ok4="$(curl -sf http://127.0.0.1:19284/v1/flex | python3 -c 'import json,sys; d=json.load(sys.stdin); ok=bool(d and sorted(d[0]["participants"]) == [1,2,3,4,5]); print("OK" if ok else "WAIT")' 2>/dev/null || echo WAIT)"
  if [[ "$ok1" == "OK" && "$ok4" == "OK" ]]; then
    converged=1
    break
  fi
  sleep 1
done
if [[ "$converged" -ne 1 ]]; then
  echo "FAIL: node 1 did not converge to 5 participants with >=4 TI-LFA repairs" >&2
  curl -s http://127.0.0.1:19281/v1/flex >&2 || true
  exit 1
fi
echo "PASS: converged to 5 participants with precomputed TI-LFA repairs"

echo "[2/5] Verifying ip -6 rule and RTN_UNREACHABLE drop for non-participating node 6..."
ip -n srv6-lab-fa1 -6 rule show | grep "1601" >/dev/null
if ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -c 2 -W 1 fd7e:7e80:6::1 >/dev/null 2>&1; then
  echo "FAIL: traffic to non-participating node 6 leaked!" >&2
  exit 1
fi
# Confirm baseline Flex-Algo forwarding to node 4 is live before triggering link-down.
if ! ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -c 2 -W 1 fd7e:7e80:4::1 >/dev/null; then
  echo "FAIL: baseline ping fd7e:7e80:1::1 -> fd7e:7e80:4::1 failed" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa4 -6 route show table 1601 >&2 || true
  exit 1
fi
echo "PASS: non-participating node 6 dropped immediately and baseline path to node 4 is live"

# Pin fa3 to its pre-convergence route to node 2 (via fa1): deterministically reproduces the window in which
# the PLR's repair first hop still returns traffic. veerd does not manage table 999.
ip -n srv6-lab-fa3 -6 route add fd7e:7e80:2::/48 via fd7e:7e8f:13::1 dev fa3-1 table 999
ip -n srv6-lab-fa3 -6 rule add to fd7e:7e80:2::/48 lookup 999 pref 50

# Policy-style SID-addressed traffic (outer DA = node 2's End.DT6 SID) must keep working during the hold.
ip -n srv6-lab-fa2 -6 addr add fd00:beef::2/128 dev lo
ip -n srv6-lab-fa1 -6 route add fd00:beef::2/128 encap seg6 mode encap.red segs fd7e:7e80:2:d010:: dev sr0
if ! ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -c 2 -W 1 fd00:beef::2 >/dev/null; then
  echo "FAIL: baseline SID-addressed ping to fd00:beef::2 failed" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa2 -6 route show table 1601 >&2 || true
  exit 1
fi

# SID-addressed traffic to node 4, behind the neighbor that will fail: policy-style packets (small and
# full-size) and an L2-in-SRv6 frame (next header 143) into a real End.DX2 SID. The veth pair, address and
# routes all live in the temporary netns, so the EXIT trap removes them.
ip -n srv6-lab-fa4 -6 addr add fd00:beef::4/128 dev lo
ip -n srv6-lab-fa1 -6 route add fd00:beef::4/128 encap seg6 mode encap.red segs fd7e:7e80:4:d010:: dev sr0 mtu 1524
ip -n srv6-lab-fa4 link add dx0 type veth peer name dx1
ip -n srv6-lab-fa4 link set dx0 up
ip -n srv6-lab-fa4 link set dx1 up
ip -n srv6-lab-fa4 -6 route add fd7e:7e80:4:f802::/64 table 1601 encap seg6local action End.DX2 oif dx0 dev sr0

sid_ping() {
  ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -M do -s "$1" -c 3 -i 0.2 -W 1 fd00:beef::4 >/dev/null
}
# Succeeds only if a frame with ethertype 0x88B5 leaves node 4's End.DX2 port.
l2_probe() {
  ip netns exec srv6-lab-fa4 python3 -c '
import socket
r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5))
r.bind(("dx1", 0)); r.settimeout(2); r.recv(2048)
' >/dev/null 2>&1 &
  local rx=$!
  sleep 0.5
  ip netns exec srv6-lab-fa1 python3 -c '
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 143)
s.bind(("fd7e:7e80:1::1", 0))
f = bytes.fromhex("ffffffffffff02000000000188b5") + b"v" * 46
for _ in range(5):
    s.sendto(f, ("fd7e:7e80:4:f802::", 0)); time.sleep(0.1)
'
  wait "$rx"
}
sid_ping 56 || { echo "FAIL: baseline small SID ping to node 4 (fd00:beef::4)" >&2; exit 1; }
sid_ping 1412 || { echo "FAIL: baseline 1460 B SID ping to node 4 (fd00:beef::4)" >&2; exit 1; }
l2_probe || { echo "FAIL: baseline L2 frame into End.DX2 on node 4" >&2; exit 1; }

echo "[3/5] Triggering fa1-2 link down and checking PLR hold + ICMPv6 TimeExceeded delta..."
before_ttl="$(ip netns exec srv6-lab-fa1 nstat -az Icmp6InTimeExcds | awk '/Icmp6InTimeExcds/{print $2}')"
before_ttl="${before_ttl:-0}"
ip -n srv6-lab-fa1 link set fa1-2 down
hold_active="False"
for _ in $(seq 1 15); do
  hold_active="$(curl -sf http://127.0.0.1:19281/v1/flex | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["plr_hold_active"])' 2>/dev/null || echo False)"
  if [[ "$hold_active" == "True" ]]; then
    break
  fi
  sleep 0.2
done
if [[ "$hold_active" != "True" ]]; then
  echo "FAIL: expected plr_hold_active=True after fa1-2 down (got ${hold_active})" >&2
  curl -s http://127.0.0.1:19281/v1/flex >&2 || true
  exit 1
fi
# Both ends of the failed link are PLRs: wait for each one's native-locator carrier to the other.
carrier_ok=0
for _ in $(seq 1 15); do
  if ip -n srv6-lab-fa1 -6 route show table 1601 | grep "^fd7e:7e80:2::/64 " >/dev/null &&
    ip -n srv6-lab-fa2 -6 route show table 1601 | grep "^fd7e:7e80:1::/64 " >/dev/null; then
    carrier_ok=1
    break
  fi
  sleep 0.2
done
r64="$(ip -n srv6-lab-fa1 -6 route show table 1601 | grep "^fd7e:7e80:2::/64 " || true)"
r48="$(ip -n srv6-lab-fa1 -6 route show table 1601 | grep "^fd7e:7e80:2::/48 " || true)"
if [[ "$carrier_ok" -ne 1 || "$r64" != *"encap seg6 mode encap.red"* || "$r64" != *"fd7e:7e80:5:2:d010::"* ||
  -z "$r48" || "$r48" == *encap* ]]; then
  echo "FAIL: expected plain /48 and carrier /64 to node 2 (/48='${r48}', /64='${r64}')" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa2 -6 route show table 1601 >&2 || true
  exit 1
fi
# With fa3 still pinned, only the carrier gets native-locator traffic past it.
if ! ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -M do -s 1412 -c 3 -i 0.2 -W 1 fd7e:7e80:2::1; then
  echo "FAIL: 1412 B DF probe to failed neighbor's locator failed during PLR hold" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa3 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa5 -6 route show table 1601 >&2 || true
  exit 1
fi
ip -n srv6-lab-fa3 -6 rule del to fd7e:7e80:2::/48 lookup 999 pref 50
ip -n srv6-lab-fa3 -6 route del fd7e:7e80:2::/48 table 999
if ! ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -M do -s 1412 -c 3 -i 0.2 -W 1 fd7e:7e80:4::1; then
  echo "FAIL: 1412 B DF TI-LFA probe failed" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa5 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa4 -6 route show table 1601 >&2 || true
  exit 1
fi
if ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -M do -s 1413 -c 1 -W 1 fd7e:7e80:4::1 >/dev/null 2>&1; then
  echo "FAIL: 1413 B DF probe unexpectedly succeeded" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  exit 1
fi
after_ttl="$(ip netns exec srv6-lab-fa1 nstat -az Icmp6InTimeExcds | awk '/Icmp6InTimeExcds/{print $2}')"
after_ttl="${after_ttl:-0}"
if [[ "$after_ttl" != "$before_ttl" ]]; then
  echo "FAIL: Icmp6InTimeExcds increased (${before_ttl} -> ${after_ttl})" >&2
  exit 1
fi
# SID-addressed traffic to node 4 must survive the hold too. The probes must run beside an encapsulated
# Step B repair, with fa3 (first hop) already converged.
ready=0
for _ in $(seq 1 15); do
  if ip -n srv6-lab-fa1 -6 route show table 1601 | grep -E "^fd7e:7e80:4::/(48|64) .*encap seg6 mode encap.red" >/dev/null &&
    ip -n srv6-lab-fa3 -6 route show table 1601 | grep "^fd7e:7e80:4::/48 .*dev fa3-5 " >/dev/null; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ "$ready" -ne 1 ]]; then
  echo "FAIL: no encapsulated repair for node 4, or fa3 not converged" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa3 -6 route show table 1601 >&2 || true
  exit 1
fi
# The carrier is on the native /64 only: a SID-addressed packet on an encapsulated /48 is dropped.
r64="$(ip -n srv6-lab-fa1 -6 route show table 1601 | grep "^fd7e:7e80:4::/64 " || true)"
r48="$(ip -n srv6-lab-fa1 -6 route show table 1601 | grep "^fd7e:7e80:4::/48 " || true)"
if [[ "$r64" != *"encap seg6 mode encap.red"* || "$r64" != *"fd7e:7e80:5:4:d010::"* ||
  -z "$r48" || "$r48" == *encap* ]]; then
  echo "FAIL: expected plain /48 and carrier /64 to node 4 (/48='${r48}', /64='${r64}')" >&2
  exit 1
fi
noroutes() { ip netns exec srv6-lab-fa4 nstat -az Ip6InNoRoutes | awk '/Ip6InNoRoutes/{print $2}'; }
before_nr="$(noroutes || true)"
# Run all three probes before judging, so one failure does not hide the others.
sid_fail=()
sid_ping 56 || sid_fail+=("FAIL [TILFA-SID-1] small SID-addressed ping to fd00:beef::4 lost during PLR hold")
sid_ping 1412 || sid_fail+=("FAIL [TILFA-SID-2] 1460 B SID-addressed ping to fd00:beef::4 lost during PLR hold")
l2_probe || sid_fail+=("FAIL [TILFA-SID-3] L2 frame (next header 143) to End.DX2 fd7e:7e80:4:f802:: lost during PLR hold")
# A probe that ran after the hold expired saw converged routes and proved nothing.
sid_hold="$(curl -sf http://127.0.0.1:19281/v1/flex | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["plr_hold_active"])' 2>/dev/null || echo False)"
if [[ "$sid_hold" != "True" ]]; then
  sid_fail+=("FAIL [TILFA-SID-HOLD] PLR hold ended before the SID probes finished; passing probes proved nothing, and failures may be late")
fi
if [[ "${#sid_fail[@]}" -ne 0 ]]; then
  printf '%s\n' "${sid_fail[@]}" >&2
  echo "diag: fa4 Ip6InNoRoutes ${before_nr} -> $(noroutes || true)" >&2
  echo "diag: PLR fa1 table 1601 routes for node 4:" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 | grep -E "^fd7e:7e80:4::/(48|64) " >&2 || true
  echo "diag: egress fa4 table 1601:" >&2
  ip -n srv6-lab-fa4 -6 route show table 1601 >&2 || true
  echo "diag: PLR fa1 and egress fa4 IPv6 drop counters:" >&2
  for ns in srv6-lab-fa1 srv6-lab-fa4; do
    echo "${ns}:" >&2
    ip netns exec "$ns" nstat -az Ip6InNoRoutes Ip6OutNoRoutes Ip6FragFails Ip6InTooBigErrors >&2 || true
  done
  exit 1
fi
echo "PASS: SID-addressed pings and the End.DX2 L2 frame to node 4 delivered during PLR hold"
# SID-addressed traffic follows the plain /48, so it may loop until fa3 converges (not yet TI-LFA
# encapsulated). Checked after the TimeExceeded delta, once fa3 has moved node 2 off fa1.
for _ in $(seq 1 15); do
  if ip -n srv6-lab-fa3 -6 route show table 1601 | grep "^fd7e:7e80:2::/48 .*dev fa3-5 " >/dev/null; then
    break
  fi
  sleep 0.2
done
if ! ip netns exec srv6-lab-fa1 ping -6 -I fd7e:7e80:1::1 -c 3 -i 0.2 -W 1 fd00:beef::2; then
  echo "FAIL: SID-addressed ping to fd00:beef::2 failed during PLR hold" >&2
  ip -n srv6-lab-fa1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-fa3 -6 route show table 1601 >&2 || true
  exit 1
fi
hold_active="$(curl -sf http://127.0.0.1:19281/v1/flex | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["plr_hold_active"])' 2>/dev/null || echo False)"
if [[ "$hold_active" != "True" ]]; then
  echo "FAIL: PLR hold ended before the in-hold probes finished; they proved nothing" >&2
  exit 1
fi
echo "PASS: PLR hold_active=${hold_active}, 1412 B DF OK, 1413 B DF blocked, Icmp6InTimeExcds delta=0"

echo "[4/5] Verifying --rollback removes all proto 199/201 routes and rules..."
for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
wait 2>/dev/null || true
PIDS=()
"$AGENT_BIN" --config "${WORK_DIR}/n1.toml" --rollback
r201="$(ip -n srv6-lab-fa1 -6 route show table all proto 201 | wc -l)"
rule201="$(ip -j -d -n srv6-lab-fa1 -6 rule show | python3 -c 'import json,sys; rs=json.load(sys.stdin); print(sum(1 for r in rs if str(r.get("protocol","")).lower() in ("201","0xc9")))')"
if [[ "$r201" -ne 0 || "$rule201" -ne 0 ]]; then
  echo "FAIL: residual proto 201 state (routes=${r201}, rules=${rule201})" >&2
  ip -d -n srv6-lab-fa1 -6 rule show >&2 || true
  exit 1
fi
echo "PASS: proto 201 routes=${r201}, rules=${rule201}"
echo "[5/5] All Stage 6B Flex-Algo & TI-LFA checks passed."
