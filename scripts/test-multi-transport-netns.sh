#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# v0.4.0 PR 5 Real-Kernel End-to-End Multi-Transport Verification (F11 + F12):
#   1. Builds a 2-node dual-stack IPv4+IPv6 WireGuard SRv6 lab (wg-t1 v4 MTU 1420, wg-t2 v6 MTU 1400)
#   2. Injects opposing directional underlay delays:
#        A -> B: IPv4 = 40 ms, IPv6 = 10 ms  (IPv6 is 30 ms faster on A -> B)
#        B -> A: IPv4 = 10 ms, IPv6 = 40 ms  (IPv4 is 30 ms faster on B -> A)
#   3. Starts live `veerd` daemons in Apply mode with `transport_mode = "per-direction"`
#   4. Verifies asymmetric per-direction convergence (A -> B on wg-t2 IPv6, B -> A on wg-t1 IPv4),
#      proto 199 IPv6 nexthops, real traffic byte-counter split, and 1360/1361 B DF MTU enforcement
#   5. Brings wg-t2 down on Node A -> verifies < 2 s failover to wg-t1 with ZERO logical LINK_DOWN
#   6. Runs `veerd --rollback` -> verifies zero proto 199 residue, untouched proto 4 fallback,
#      and byte-for-byte zero root-netns contamination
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

NS_A="srv6-lab-mt-a"
NS_B="srv6-lab-mt-b"
TMP_DIR="$(mktemp -d)"
PID_A=""
PID_B=""

# Milliseconds since boot (10 ms steps): CI virtual machines step the wall clock back.
now_ms() {
  local up _
  read -r up _ < /proc/uptime
  echo "$((10#${up/./} * 10))"
}

snapshot_root() {
  local out="$1"
  {
    echo "=== V4_ROUTES ==="
    ip -4 route show table all 2>/dev/null | sort
    echo "=== V6_ROUTES ==="
    ip -6 route show table all 2>/dev/null | sort
    echo "=== V4_RULES ==="
    ip -4 rule show 2>/dev/null | sort
    echo "=== V6_RULES ==="
    ip -6 rule show 2>/dev/null | sort
    echo "=== NEXTHOPS ==="
    ip nexthop show 2>/dev/null | sort
  } > "$out"
}

stop_daemons() {
  for p in "$PID_A" "$PID_B"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  PID_A=""
  PID_B=""
}

cleanup_netns() {
  stop_daemons
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
}

cleanup_all() {
  cleanup_netns
  rm -rf "$TMP_DIR"
}
trap cleanup_all EXIT

cleanup_netns
snapshot_root "${TMP_DIR}/root-before.txt"

echo "=== [MT-0] Kernel $(uname -r): building 2-node dual-stack WG (v4+v6) SRv6 lab ==="
ip netns add "$NS_A"
ip netns add "$NS_B"
ip -n "$NS_A" link set lo up
ip -n "$NS_B" link set lo up

ip link add u4-a type veth peer name u4-b
ip link add u6-a type veth peer name u6-b
ip link set u4-a netns "$NS_A"
ip link set u6-a netns "$NS_A"
ip link set u4-b netns "$NS_B"
ip link set u6-b netns "$NS_B"

for ns in "$NS_A" "$NS_B"; do
  ip netns exec "$ns" sysctl -qw \
    net.ipv4.ip_forward=1 \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0 \
    net.vrf.strict_mode=1
done

ip -n "$NS_A" link set u4-a up
ip -n "$NS_A" link set u6-a up
ip -n "$NS_B" link set u4-b up
ip -n "$NS_B" link set u6-b up
ip -n "$NS_A" addr add 198.51.100.1/30 dev u4-a
ip -n "$NS_B" addr add 198.51.100.2/30 dev u4-b
ip -n "$NS_A" addr add 2001:db8:12::1/64 dev u6-a nodad
ip -n "$NS_B" addr add 2001:db8:12::2/64 dev u6-b nodad

# Opposing directional delays:
#   A -> B favors IPv6 (u6-a=10ms vs u4-a=40ms)
#   B -> A favors IPv4 (u4-b=10ms vs u6-b=40ms)
tc -n "$NS_A" qdisc add dev u4-a root netem delay 40ms
tc -n "$NS_A" qdisc add dev u6-a root netem delay 10ms
tc -n "$NS_B" qdisc add dev u4-b root netem delay 10ms
tc -n "$NS_B" qdisc add dev u6-b root netem delay 40ms

umask 077
A1_PRIV="$(wg genkey)"; A1_PUB="$(printf '%s' "$A1_PRIV" | wg pubkey)"
B1_PRIV="$(wg genkey)"; B1_PUB="$(printf '%s' "$B1_PRIV" | wg pubkey)"
A2_PRIV="$(wg genkey)"; A2_PUB="$(printf '%s' "$A2_PRIV" | wg pubkey)"
B2_PRIV="$(wg genkey)"; B2_PUB="$(printf '%s' "$B2_PRIV" | wg pubkey)"

for ns in "$NS_A" "$NS_B"; do
  ip -n "$ns" link add wg-t1 type wireguard
  ip -n "$ns" link add wg-t2 type wireguard
  ip -n "$ns" link set wg-t1 mtu 1420 up
  ip -n "$ns" link set wg-t2 mtu 1400 up
  ip netns exec "$ns" sysctl -qw \
    net.ipv6.conf.wg-t1.seg6_enabled=1 \
    net.ipv6.conf.wg-t2.seg6_enabled=1
done

ip netns exec "$NS_A" wg setconf wg-t1 /dev/stdin <<EOF
[Interface]
PrivateKey = ${A1_PRIV}
ListenPort = 51951
[Peer]
PublicKey = ${B1_PUB}
Endpoint = 198.51.100.2:51951
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip netns exec "$NS_B" wg setconf wg-t1 /dev/stdin <<EOF
[Interface]
PrivateKey = ${B1_PRIV}
ListenPort = 51951
[Peer]
PublicKey = ${A1_PUB}
Endpoint = 198.51.100.1:51951
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip netns exec "$NS_A" wg setconf wg-t2 /dev/stdin <<EOF
[Interface]
PrivateKey = ${A2_PRIV}
ListenPort = 51952
[Peer]
PublicKey = ${B2_PUB}
Endpoint = [2001:db8:12::2]:51952
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip netns exec "$NS_B" wg setconf wg-t2 /dev/stdin <<EOF
[Interface]
PrivateKey = ${B2_PRIV}
ListenPort = 51952
[Peer]
PublicKey = ${A2_PUB}
Endpoint = [2001:db8:12::1]:51952
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip -n "$NS_A" addr add 10.98.12.1/30 dev wg-t1
ip -n "$NS_B" addr add 10.98.12.2/30 dev wg-t1
ip -n "$NS_A" addr add 10.98.212.1/30 dev wg-t2
ip -n "$NS_B" addr add 10.98.212.2/30 dev wg-t2

# Warm up both WireGuard sessions
ip netns exec "$NS_A" ping -c 2 -W 2 10.98.12.2 >/dev/null
ip netns exec "$NS_A" ping -c 2 -W 2 10.98.212.2 >/dev/null

# SRv6 uSID + VRF layout
for ns in "$NS_A" "$NS_B"; do
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010
  ip -n "$ns" link set vrf-c10 up
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1010
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
  ip -n "$ns" link add svc10 type dummy
  ip -n "$ns" link set svc10 master vrf-c10 up
done

ip -n "$NS_A" addr add fd7e:7e00:1::1/128 dev sr0 nodad
ip -n "$NS_A" addr add 10.99.1.1/24 dev svc10
ip -n "$NS_A" sr tunsrc set fd7e:7e00:1::1
ip -n "$NS_A" -6 route replace fd7e:7e00:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_A" -6 route replace fd7e:7e00:1:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10 proto 4
ip -n "$NS_A" -6 route add fd7e:7e00:2::/48 dev wg-t1 proto 4 metric 1024
ip -n "$NS_A" -6 route add fd7e:7e0f:2::/48 dev wg-t1 proto 4 metric 1024

ip -n "$NS_B" addr add fd7e:7e00:2::1/128 dev sr0 nodad
ip -n "$NS_B" addr add 10.99.2.1/24 dev svc10
ip -n "$NS_B" sr tunsrc set fd7e:7e00:2::1
ip -n "$NS_B" -6 route replace fd7e:7e00:2::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_B" -6 route replace fd7e:7e00:2:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10 proto 4
ip -n "$NS_B" -6 route add fd7e:7e00:1::/48 dev wg-t1 proto 4 metric 1024
ip -n "$NS_B" -6 route add fd7e:7e0f:1::/48 dev wg-t1 proto 4 metric 1024

PSK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

cat > "${TMP_DIR}/a.toml" <<EOF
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
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = true

[probe]
node_id = 1
node_name = "node-a"
netns = "${NS_A}"
probe_port = 52010
metrics_bind = "127.0.0.1:19581"
psk_hex = "${PSK}"
probe_interval_ms = 50
mtu_interval_s = 10
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "wg-t1"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 1000.0
underlay = "ipv4"
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-t2"
local_addr = "10.98.212.1"
remote_addr = "10.98.212.2"
configured_mtu = 1400
underlay = "ipv6"

[[policies]]
name = "to-b-c10"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.99.2.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF

cat > "${TMP_DIR}/b.toml" <<EOF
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
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = true

[probe]
node_id = 2
node_name = "node-b"
netns = "${NS_B}"
probe_port = 52010
metrics_bind = "127.0.0.1:19582"
psk_hex = "${PSK}"
probe_interval_ms = 50
mtu_interval_s = 10
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "node-a"
iface = "wg-t1"
local_addr = "10.98.12.2"
remote_addr = "10.98.12.1"
configured_mtu = 1420
capacity_mbps = 1000.0
underlay = "ipv4"
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-t2"
local_addr = "10.98.212.2"
remote_addr = "10.98.212.1"
configured_mtu = 1400
underlay = "ipv6"

[[policies]]
name = "to-a-c10"
endpoint = 1
color = 10
objective = "min-latency"
dst_prefix = "10.99.1.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF
chmod 600 "${TMP_DIR}/a.toml" "${TMP_DIR}/b.toml"

"$VEERD_BIN" --config "${TMP_DIR}/a.toml" >"${TMP_DIR}/a.log" 2>&1 &
PID_A=$!
"$VEERD_BIN" --config "${TMP_DIR}/b.toml" >"${TMP_DIR}/b.log" 2>&1 &
PID_B=$!

echo "=== [MT-1] Waiting for asymmetric dual-stack convergence (A->B on wg-t2 v6, B->A on wg-t1 v4) ==="
CONVERGED=0
for _ in $(seq 1 35); do
  if python3 - <<'PY' 2>/dev/null
import json, urllib.request
ga = json.loads(urllib.request.urlopen("http://127.0.0.1:19581/v1/graph", timeout=1).read())
gb = json.loads(urllib.request.urlopen("http://127.0.0.1:19582/v1/graph", timeout=1).read())
pa = json.loads(urllib.request.urlopen("http://127.0.0.1:19581/v1/paths", timeout=1).read())
pb = json.loads(urllib.request.urlopen("http://127.0.0.1:19582/v1/paths", timeout=1).read())
ta = {t["transport_id"]: t for t in ga.get("transports", [])}
tb = {t["transport_id"]: t for t in gb.get("transports", [])}
assert ta.get(2, {}).get("active_outbound") is True, ta
assert tb.get(1, {}).get("active_outbound") is True, tb
assert ta.get(1, {}).get("mtu_verified") and ta.get(2, {}).get("mtu_verified"), ta
assert pa and pa[0]["in_sync"] and pa[0]["inner_mtu"] == 1360, pa
assert pb and pb[0]["in_sync"] and pb[0]["inner_mtu"] == 1360, pb
PY
  then
    CONVERGED=1
    break
  fi
  sleep 1
done

if [[ "$CONVERGED" -ne 1 ]]; then
  echo "FAIL: multi-transport did not converge asymmetrically within 35s" >&2
  echo "--- a.log ---" >&2; cat "${TMP_DIR}/a.log" >&2 || true
  echo "--- b.log ---" >&2; cat "${TMP_DIR}/b.log" >&2 || true
  ip -n "$NS_A" -6 nexthop show >&2 || true
  exit 1
fi

nh_a="$(ip -n "$NS_A" -6 nexthop show)"
nh_b="$(ip -n "$NS_B" -6 nexthop show)"
grep -q 'dev wg-t2.*proto 199' <<<"$nh_a" || { echo "FAIL: Node A nexthop not on wg-t2 proto 199"; echo "$nh_a"; exit 1; }
grep -q 'dev wg-t1.*proto 199' <<<"$nh_b" || { echo "FAIL: Node B nexthop not on wg-t1 proto 199"; echo "$nh_b"; exit 1; }
echo "PASS [MT-1]: Node A selected wg-t2 (IPv6) while Node B kept wg-t1 (IPv4), monotonic min inner_mtu=1360."

echo "=== [MT-2] Verifying live asymmetric dual-stack byte split & 1360/1361 B DF MTU ==="
t1_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_bytes)
t2_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_bytes)
t1_rx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/rx_bytes)
t2_rx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/rx_bytes)
ip netns exec "$NS_A" ping -I vrf-c10 -c 30 -i 0.01 -s 1000 10.99.2.1 >/dev/null
t1_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_bytes)
t2_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_bytes)
t1_rx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/rx_bytes)
t2_rx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/rx_bytes)
dt1_tx=$((t1_tx1 - t1_tx0))
dt2_tx=$((t2_tx1 - t2_tx0))
dt1_rx=$((t1_rx1 - t1_rx0))
dt2_rx=$((t2_rx1 - t2_rx0))
echo "Node A byte delta: tx(v4=${dt1_tx}, v6=${dt2_tx}) rx(v4=${dt1_rx}, v6=${dt2_rx})"
[[ "$dt2_tx" -gt 25000 && "$dt1_tx" -lt 8000 ]] || { echo "FAIL: A->B data did not steer onto wg-t2 (v6)"; exit 1; }
[[ "$dt1_rx" -gt 25000 && "$dt2_rx" -lt 8000 ]] || { echo "FAIL: B->A return data did not stay on wg-t1 (v4)"; exit 1; }

# DF MTU verification: 1360 B L3 (1332 payload + 28 IPv4/ICMP) MUST pass; 1361 B (1333) MUST fail!
ip netns exec "$NS_A" ping -I vrf-c10 -M do -c 3 -i 0.05 -s 1332 10.99.2.1 >/dev/null
if ip netns exec "$NS_A" ping -I vrf-c10 -M do -c 2 -W 1 -s 1333 10.99.2.1 >/dev/null 2>&1; then
  echo "FAIL: 1361 B DF packet unexpectedly succeeded over 1400 B underlay (inner_mtu=1360)" >&2
  exit 1
fi
echo "PASS [MT-2]: Asymmetric v6-out / v4-in byte split and 1360/1361 B DF boundary verified."

echo "=== [MT-3] Single-transport carrier down (wg-t2 down) -> sub-second failover with ZERO logical LINK_DOWN ==="
t_down_start=$(now_ms)
ip -n "$NS_A" link set wg-t2 down
FO_OK=0
for _ in $(seq 1 20); do
  nh_a_fo="$(ip -n "$NS_A" -6 nexthop show)"
  if grep -q 'dev wg-t1.*proto 199' <<<"$nh_a_fo"; then
    FO_OK=1
    break
  fi
  sleep 0.1
done
t_down_end=$(now_ms)
fo_ms=$((t_down_end - t_down_start))
[[ "$FO_OK" -eq 1 ]] || { echo "FAIL: Node A did not fail over nexthop to wg-t1 within 2s"; ip -n "$NS_A" -6 nexthop show; exit 1; }
echo "Single-transport failover completed in ${fo_ms} ms"
[[ "$fo_ms" -lt 1500 ]] || { echo "FAIL: failover took ${fo_ms} ms (>= 1500 ms)"; exit 1; }

python3 - <<'PY'
import json, urllib.request
ga = json.loads(urllib.request.urlopen("http://127.0.0.1:19581/v1/graph", timeout=2).read())
edges = {(e["src"], e["dst"]): e for e in ga.get("edges", [])}
assert edges[(1, 2)]["link_down"] is False, edges[(1, 2)]
assert edges[(2, 1)]["link_down"] is False, edges[(2, 1)]
PY
ip netns exec "$NS_A" ping -I vrf-c10 -c 5 -i 0.05 10.99.2.1 >/dev/null
echo "PASS [MT-3]: Failover to wg-t1 in ${fo_ms} ms with logical link_down=false and uninterrupted forwarding."

echo "=== [MT-3b] Silent blackholed primary underlay (wg-t1 stays UP) > 3x mtu_interval_s & > lsa_ttl_s (Opus P0-1 + P1-1) ==="
ip -n "$NS_A" link set wg-t2 up
sleep 3
# Blackhole IPv4 underlay completely while wg-t1 remains UP/RUNNING on both nodes.
tc -n "$NS_A" qdisc replace dev u4-a root netem loss 100%
tc -n "$NS_B" qdisc replace dev u4-b root netem loss 100%
# Wait 35 s (> 3 * mtu_interval_s=10s AND > lsa_ttl_s=10s) so control frames traverse wg-t2,
# reference splice holds, and MTU binary search is NOT poisoned by outage timeouts.
sleep 35
nh_a_bh="$(ip -n "$NS_A" -6 nexthop show)"
nh_b_bh="$(ip -n "$NS_B" -6 nexthop show)"
grep -q 'dev wg-t2.*proto 199' <<<"$nh_a_bh" || { echo "FAIL: Node A did not steer to wg-t2 under primary blackhole"; echo "$nh_a_bh"; exit 1; }
grep -q 'dev wg-t2.*proto 199' <<<"$nh_b_bh" || { echo "FAIL: Node B did not fail over to wg-t2 under primary blackhole"; echo "$nh_b_bh"; exit 1; }
python3 - <<'PY'
import json, urllib.request
for port, name in [(19581, "A"), (19582, "B")]:
    g = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/graph", timeout=2).read())
    p = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/paths", timeout=2).read())
    m = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2).read().decode()
    edges = {(e["src"], e["dst"]): e for e in g.get("edges", [])}
    assert (1, 2) in edges and (2, 1) in edges, f"{name} missing edges after >lsa_ttl_s: {edges}"
    assert edges[(1, 2)]["link_down"] is False and edges[(2, 1)]["link_down"] is False, f"{name} link_down: {edges}"
    assert p and p[0]["inner_mtu"] == 1360, f"{name} MTU cascaded from 1360 during primary blackhole: {p}"
    splice_lines = [l for l in m.splitlines() if l.startswith("te_transport_reference_splice_total ")]
    assert splice_lines and int(splice_lines[0].split()[1]) >= 1, f"{name} missing reference splice: {splice_lines}"
PY
ip netns exec "$NS_A" ping -I vrf-c10 -c 5 -i 0.05 10.99.2.1 >/dev/null
echo "PASS [MT-3b]: Control plane, gauge splice, and 1360 B MTU survived 35s silent primary blackhole (>3x mtu_interval_s)."

echo "=== [MT-3c] Primary recovery/unsplice, post-recovery MTU stability & wg-t1 flap proto 4 self-heal (Opus P1-1 + P1-2) ==="
tc -n "$NS_A" qdisc replace dev u4-a root netem delay 40ms
tc -n "$NS_B" qdisc replace dev u4-b root netem delay 10ms
# Wait 14 s (> 1 full mtu_interval_s=10s after recovery) and verify MTU NEVER cascades to 1280 B on recovery!
sleep 14
python3 - <<'PY'
import json, urllib.request
for port, name in [(19581, "A"), (19582, "B")]:
    p = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/paths", timeout=2).read())
    m = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2).read().decode()
    assert p and p[0]["inner_mtu"] == 1360, f"{name} MTU cascaded from 1360 after primary recovery: {p}"
    splice_lines = [l for l in m.splitlines() if l.startswith("te_transport_reference_splice_total ")]
    assert splice_lines and int(splice_lines[0].split()[1]) >= 2, f"{name} did not unsplice on primary recovery: {splice_lines}"
PY
# Flap wg-t1 alone on Node A while wg-t2 remains UP (Linux NETDEV_DOWN wipes proto 4 dev wg-t1 routes).
ip -n "$NS_A" link set wg-t1 down
sleep 1
ip -n "$NS_A" link set wg-t1 up
sleep 2
p4_repaired="$(ip -n "$NS_A" -6 route show proto 4)"
grep -qE '^fd7e:7e00:2::/48 dev wg-t1 .*metric 1024' <<<"$p4_repaired" || {
  echo "FAIL: veerd did not repair proto 4 fallback after single-transport wg-t1 flap" >&2
  echo "$p4_repaired" >&2
  exit 1
}
echo "PASS [MT-3c]: Primary recovery/unsplice and single-transport wg-t1 flap proto 4 self-heal verified."

# Transport of a node's nexthop towards its peer.
nh_dev() { # <netns>
  ip -n "$1" -6 nexthop show proto 199 | sed -n 's/.* dev \(wg-t[12]\) .*/\1/p' | head -1
}

# The hold-down may have grown to max_hold_s (30 s) by now, and the loss average needs some seconds.
wait_dev() { # <netns> <dev> <timeout s> <what>
  local end=$((SECONDS + $3)) t0=$SECONDS
  while ((SECONDS < end)); do
    if [[ "$(nh_dev "$1")" == "$2" ]]; then
      echo "  $4: on $2 after $((SECONDS - t0)) s"
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: $4: not on $2 within $3 s (now on $(nh_dev "$1"))" >&2
  echo "--- a.log ---" >&2; tail -40 "${TMP_DIR}/a.log" >&2 || true
  echo "--- b.log ---" >&2; tail -40 "${TMP_DIR}/b.log" >&2 || true
  exit 1
}

stop_node() { # <A|B>
  local -n pid="PID_$1"
  kill "$pid"
  wait "$pid" 2>/dev/null || true
  pid=""
}

start_node() { # <A|B>
  local -n pid="PID_$1"
  local n="${1,,}"
  "$VEERD_BIN" --config "${TMP_DIR}/${n}.toml" >>"${TMP_DIR}/${n}.log" 2>&1 &
  pid=$!
}

# Netem on one node's end of an underlay: u4 carries wg-t1, u6 wg-t2.
netem() { # <A|B> <u4|u6> <netem arguments>...
  local -n ns="NS_$1"
  local dev="$2-${1,,}"
  shift 2
  tc -n "$ns" qdisc replace dev "$dev" root netem "$@"
}

echo "=== [MT-5] Lossy active transport (per-direction): leaves it, once, and returns when it is clean ==="
wait_dev "$NS_A" wg-t2 90 "A before the loss"
netem A u6 delay 10ms loss 40%
wait_dev "$NS_A" wg-t1 90 "A with 40 % loss on wg-t2"
for _ in $(seq 1 100); do
  [[ "$(nh_dev "$NS_A")" == "wg-t1" ]] || { echo "FAIL: A went back to the lossy wg-t2" >&2; exit 1; }
  sleep 0.2
done
netem A u6 delay 10ms
wait_dev "$NS_A" wg-t2 90 "A after the loss"
echo "PASS [MT-5]: 40 % loss moved A to wg-t1 without flapping, and back once wg-t2 was clean."

echo "=== [MT-6] Restart on the secondary transport: the nexthop never leaves it ==="
ip netns exec "$NS_A" ping -I vrf-c10 -i 0.1 -c 250 -W 1 10.99.2.1 >"${TMP_DIR}/restart-ping.txt" 2>&1 &
PING_PID=$!
sleep 1
stop_node A
sleep 2
start_node A
for _ in $(seq 1 100); do
  dev="$(nh_dev "$NS_A")"
  [[ "$dev" == "wg-t2" ]] || { echo "FAIL: A moved to '${dev}' after a restart on wg-t2" >&2; tail -40 "${TMP_DIR}/a.log" >&2; exit 1; }
  sleep 0.2
done
wait "$PING_PID" || true
rx="$(sed -n 's/.* \([0-9]*\) received.*/\1/p' "${TMP_DIR}/restart-ping.txt")"
[[ "${rx:-0}" -ge 245 ]] || { echo "FAIL: only ${rx:-0} of 250 pings answered across the restart" >&2; exit 1; }
echo "PASS [MT-6]: A stayed on wg-t2 across a restart, ${rx} of 250 pings answered."

echo "=== [MT-7] Restart on a secondary transport that died meanwhile: traffic must leave it ==="
stop_node A
netem A u6 loss 100%
netem B u6 loss 100%
start_node A
wait_dev "$NS_A" wg-t1 20 "A alone restarted, wg-t2 dead"
ip netns exec "$NS_A" ping -I vrf-c10 -c 5 -i 0.05 10.99.2.1 >/dev/null
netem A u6 delay 10ms
netem B u6 delay 40ms
wait_dev "$NS_A" wg-t2 90 "A with wg-t2 back"
# Neither node has ever heard the other on wg-t2 then, so there is no report that it is down.
stop_node A
stop_node B
netem A u6 loss 100%
netem B u6 loss 100%
start_node A
start_node B
wait_dev "$NS_A" wg-t1 30 "both restarted, wg-t2 dead"
ip netns exec "$NS_A" ping -I vrf-c10 -c 5 -i 0.05 10.99.2.1 >/dev/null
netem A u6 delay 10ms
netem B u6 delay 40ms
echo "PASS [MT-7]: A left a dead wg-t2 after its own restart and after a restart of both nodes."

echo "=== [MT-8] transport_mode = failover: a lossy primary is left, and used again once clean ==="
stop_node A
stop_node B
sed -i 's/^transport_mode = .*/transport_mode = "failover"/' "${TMP_DIR}/a.toml" "${TMP_DIR}/b.toml"
start_node A
start_node B
wait_dev "$NS_A" wg-t1 90 "A on the primary"
sleep 15 # both transports measured and MTU-verified
[[ "$(nh_dev "$NS_A")" == "wg-t1" ]] || { echo "FAIL: A left a clean primary in failover mode" >&2; exit 1; }
netem A u4 delay 40ms loss 40%
wait_dev "$NS_A" wg-t2 90 "A with 40 % loss on the primary"
netem A u4 delay 40ms
wait_dev "$NS_A" wg-t1 90 "A after the loss"
echo "PASS [MT-8]: failover mode left a primary with 40 % loss and returned to it."

echo "=== [MT-4] --rollback cleanliness, untouched proto 4 fallback & zero root-netns contamination ==="
stop_daemons
"$VEERD_BIN" --config "${TMP_DIR}/a.toml" --rollback
"$VEERD_BIN" --config "${TMP_DIR}/b.toml" --rollback

for ns in "$NS_A" "$NS_B"; do
  rem_v4="$(ip -n "$ns" -4 route show table all proto 199 | wc -l)"
  rem_v6="$(ip -n "$ns" -6 route show table all proto 199 | wc -l)"
  rem_nh="$(ip -n "$ns" -6 nexthop show proto 199 | wc -l)"
  [[ "$rem_v4" -eq 0 && "$rem_v6" -eq 0 && "$rem_nh" -eq 0 ]] || {
    echo "FAIL: residual proto 199 state in $ns (v4=$rem_v4 v6=$rem_v6 nh=$rem_nh)" >&2
    exit 1
  }
  p4_routes="$(ip -n "$ns" -6 route show proto 4)"
  if [[ "$ns" == "$NS_A" ]]; then
    want_peer="2"
  else
    want_peer="1"
  fi
  grep -qE "^fd7e:7e00:${want_peer}::/48 dev wg-t1 .*metric 1024" <<<"$p4_routes" || {
      echo "FAIL: proto 4 uSID fallback locator missing in $ns after rollback" >&2
      echo "--- proto 4 routes in $ns ---" >&2
      echo "$p4_routes" >&2
      echo "--- all v6 routes in $ns ---" >&2
      ip -n "$ns" -6 route show >&2 || true
      exit 1
    }
  grep -qE "^fd7e:7e0f:${want_peer}::/48 dev wg-t1 .*metric 1024" <<<"$p4_routes" || {
      echo "FAIL: proto 4 full fallback locator missing in $ns after rollback" >&2
      echo "$p4_routes" >&2
      exit 1
    }
  for dst in "fd7e:7e00:${want_peer}::1" "fd7e:7e0f:${want_peer}::1"; do
    rget="$(ip -n "$ns" -6 route get "$dst")"
    grep -q 'dev wg-t1' <<<"$rget" || {
      echo "FAIL: route get $dst in $ns did not resolve to wg-t1 after rollback: $rget" >&2
      exit 1
    }
  done
done

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
echo "ALL_MULTI_TRANSPORT_NETNS_TESTS_PASSED"
