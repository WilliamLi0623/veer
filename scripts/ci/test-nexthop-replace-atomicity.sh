#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# v0.4.0 PR 0 Real-Kernel Verification:
# Proves on live Linux 6.12 LTS and Linux 7.0+ kernels:
#   1. RTM_NEWNEXTHOP NLM_F_REPLACE atomicity (0 referencing routes dropped over 50 toggles)
#   2. Immediate SRv6 seg6 encap.red dst_cache refresh on device-only IPv6 nexthop replace
#   3. True per-direction asymmetric dual-stack WireGuard forwarding:
#      A -> B over IPv6-underlay WG (wg-t2) while B -> A returns over IPv4-underlay WG (wg-t1)
#   4. Ordered rollback restoring untouched proto 4 metric 1024 fallback locators
#   5. Byte-for-byte zero root-netns contamination
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

NS_A="srv6-lab-nh-a"
NS_B="srv6-lab-nh-b"
TMP_DIR="$(mktemp -d)"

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

cleanup_netns() {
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

echo "=== [NH-0] Kernel $(uname -r): setting up isolated 2-netns dual-stack WG (v4+v6) SRv6 lab ==="
ip netns add "$NS_A"
ip netns add "$NS_B"
ip -n "$NS_A" link set lo up
ip -n "$NS_B" link set lo up

# Underlay veth pairs: u4 carries IPv4 WG UDP, u6 carries IPv6 WG UDP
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
    net.ipv4.conf.default.rp_filter=0
done

ip -n "$NS_A" link set u4-a up
ip -n "$NS_A" link set u6-a up
ip -n "$NS_B" link set u4-b up
ip -n "$NS_B" link set u6-b up

ip -n "$NS_A" addr add 198.51.100.1/30 dev u4-a
ip -n "$NS_B" addr add 198.51.100.2/30 dev u4-b
ip -n "$NS_A" addr add 2001:db8:12::1/64 dev u6-a nodad
ip -n "$NS_B" addr add 2001:db8:12::2/64 dev u6-b nodad

# Ephemeral WireGuard keys (distinct per transport, never written to disk)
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
done

# Transport 1: IPv4 underlay WireGuard (wg-t1)
ip netns exec "$NS_A" wg setconf wg-t1 /dev/stdin <<EOF
[Interface]
PrivateKey = ${A1_PRIV}
ListenPort = 51941

[Peer]
PublicKey = ${B1_PUB}
Endpoint = 198.51.100.2:51941
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip netns exec "$NS_B" wg setconf wg-t1 /dev/stdin <<EOF
[Interface]
PrivateKey = ${B1_PRIV}
ListenPort = 51941

[Peer]
PublicKey = ${A1_PUB}
Endpoint = 198.51.100.1:51941
AllowedIPs = 0.0.0.0/0, ::/0
EOF

# Transport 2: IPv6 underlay WireGuard (wg-t2)
ip netns exec "$NS_A" wg setconf wg-t2 /dev/stdin <<EOF
[Interface]
PrivateKey = ${A2_PRIV}
ListenPort = 51942

[Peer]
PublicKey = ${B2_PUB}
Endpoint = [2001:db8:12::2]:51942
AllowedIPs = 0.0.0.0/0, ::/0
EOF

ip netns exec "$NS_B" wg setconf wg-t2 /dev/stdin <<EOF
[Interface]
PrivateKey = ${B2_PRIV}
ListenPort = 51942

[Peer]
PublicKey = ${A2_PUB}
Endpoint = [2001:db8:12::1]:51942
AllowedIPs = 0.0.0.0/0, ::/0
EOF

# Inner IPv4 probe /30 addresses (mirroring Veer per-transport inner probes)
ip -n "$NS_A" addr add 10.98.12.1/30 dev wg-t1
ip -n "$NS_B" addr add 10.98.12.2/30 dev wg-t1
ip -n "$NS_A" addr add 10.98.212.1/30 dev wg-t2
ip -n "$NS_B" addr add 10.98.212.2/30 dev wg-t2
for ns in "$NS_A" "$NS_B"; do
  ip netns exec "$ns" sysctl -qw \
    net.ipv6.conf.wg-t1.seg6_enabled=1 \
    net.ipv6.conf.wg-t2.seg6_enabled=1
done

# Warm up both WireGuard sessions over their respective IPv4 and IPv6 underlays
ip netns exec "$NS_A" ping -c 2 -W 2 10.98.12.2 >/dev/null
ip netns exec "$NS_A" ping -c 2 -W 2 10.98.212.2 >/dev/null

# SRv6 uSID + VRF setup on A and B (matches demo/run.sh production layout)
for ns in "$NS_A" "$NS_B"; do
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010
  ip -n "$ns" link set vrf-c10 up
  ip netns exec "$ns" sysctl -qw net.vrf.strict_mode=1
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
# Untouched proto 4 fallback locators (metric 1024) pointing to primary transport wg-t1
ip -n "$NS_A" -6 route add fd7e:7e00:2::/48 dev wg-t1 proto 4 metric 1024
ip -n "$NS_A" -6 route add fd7e:7e0f:2::/48 dev wg-t1 proto 4 metric 1024

ip -n "$NS_B" addr add fd7e:7e00:2::1/128 dev sr0 nodad
ip -n "$NS_B" addr add 10.99.2.1/24 dev svc10
ip -n "$NS_B" sr tunsrc set fd7e:7e00:2::1
ip -n "$NS_B" -6 route replace fd7e:7e00:2::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_B" -6 route replace fd7e:7e00:2:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10 proto 4
# B keeps return path B -> A fixed on wg-t1 (IPv4 underlay) to test asymmetric dual-stack!
ip -n "$NS_B" -6 route add fd7e:7e00:1::/48 dev wg-t1 proto 4 metric 1024
ip -n "$NS_B" -4 route replace 10.99.1.0/24 table 1010 encap seg6 mode encap.red segs fd7e:7e00:1:d010:: dev sr0 proto 199

# Install per-peer IPv6 nexthop id 40002 (proto 199) + metric 512 /48 locator overrides on A
ip -n "$NS_A" -6 nexthop replace id 40002 dev wg-t1 proto 199
ip -n "$NS_A" -6 nexthop show
ip -n "$NS_A" -6 route replace fd7e:7e00:2::/48 nhid 40002 proto 199 metric 512
ip -n "$NS_A" -6 route replace fd7e:7e0f:2::/48 nhid 40002 proto 199 metric 512
ip -n "$NS_A" -4 route replace 10.99.2.0/24 table 1010 encap seg6 mode encap.red segs fd7e:7e00:2:d010:: dev sr0 proto 199

count_proto199_v6() {
  ip -n "$NS_A" -6 route show proto 199 | grep -cE '^fd7e:7e0[0f]:2::/48 ' || true
}

route_get_dev() {
  local dst="$1"
  ip -n "$NS_A" -6 route get "$dst" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}'
}

echo "=== [NH-1] Verify initial resolution and symmetric IPv4-underlay SRv6 traffic on wg-t1 ==="
[[ "$(count_proto199_v6)" -eq 2 ]] || { echo "FAIL: expected 2 proto-199 /48 routes"; exit 1; }
[[ "$(route_get_dev fd7e:7e00:2::1)" == "wg-t1" ]] || { echo "FAIL: expected wg-t1"; exit 1; }
[[ "$(route_get_dev fd7e:7e0f:2::1)" == "wg-t1" ]] || { echo "FAIL: expected wg-t1 for full prefix"; exit 1; }

t1_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_packets)
t2_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_packets)
ip netns exec "$NS_A" ping -c 5 -i 0.05 -I vrf-c10 10.99.2.1 >/dev/null
t1_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_packets)
t2_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_packets)
d1=$((t1_tx1 - t1_tx0))
d2=$((t2_tx1 - t2_tx0))
echo "Initial SRv6 ping tx delta: wg-t1(v4)=+${d1}, wg-t2(v6)=+${d2}"
[[ "$d1" -ge 5 && "$d2" -eq 0 ]] || { echo "FAIL: initial traffic did not stay on wg-t1 (d1=$d1 d2=$d2)"; exit 1; }

echo "=== [NH-2] Atomic RTM_NEWNEXTHOP replace wg-t1(v4) -> wg-t2(v6) and verify asymmetric dual-stack ==="
ip -n "$NS_A" -6 nexthop replace id 40002 dev wg-t2 proto 199
ip -n "$NS_A" -6 nexthop show
[[ "$(count_proto199_v6)" -eq 2 ]] || { echo "FAIL: nexthop replace dropped referencing routes!"; exit 1; }
[[ "$(route_get_dev fd7e:7e00:2::1)" == "wg-t2" ]] || { echo "FAIL: route get did not switch to wg-t2"; exit 1; }
[[ "$(route_get_dev fd7e:7e0f:2::1)" == "wg-t2" ]] || { echo "FAIL: full prefix did not switch to wg-t2"; exit 1; }

t1_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_packets)
t2_tx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_packets)
t1_rx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/rx_packets)
t2_rx0=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/rx_packets)
ip netns exec "$NS_A" ping -c 5 -i 0.05 -I vrf-c10 10.99.2.1 >/dev/null
t1_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/tx_packets)
t2_tx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/tx_packets)
t1_rx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t1/statistics/rx_packets)
t2_rx1=$(ip netns exec "$NS_A" cat /sys/class/net/wg-t2/statistics/rx_packets)
d1_tx=$((t1_tx1 - t1_tx0))
d2_tx=$((t2_tx1 - t2_tx0))
d1_rx=$((t1_rx1 - t1_rx0))
d2_rx=$((t2_rx1 - t2_rx0))
echo "Post-replace asymmetric dual-stack delta: tx(v4=+${d1_tx}, v6=+${d2_tx}) rx(v4=+${d1_rx}, v6=+${d2_rx})"
[[ "$d2_tx" -ge 5 && "$d1_tx" -eq 0 ]] || { echo "FAIL: outbound seg6 encap.red dst_cache did not switch to wg-t2"; exit 1; }
[[ "$d1_rx" -ge 5 && "$d2_rx" -eq 0 ]] || { echo "FAIL: return path did not remain on wg-t1 (asymmetric split broken)"; exit 1; }

echo "=== [NH-3] 50x rapid replace stress check (zero route deletion, immediate resolution) ==="
for i in $(seq 1 50); do
  if (( i % 2 == 1 )); then
    want="wg-t1"
  else
    want="wg-t2"
  fi
  ip -n "$NS_A" -6 nexthop replace id 40002 dev "$want" proto 199
  if [[ "$(count_proto199_v6)" -ne 2 ]]; then
    echo "FAIL: iteration $i route count != 2" >&2
    exit 1
  fi
  got="$(route_get_dev fd7e:7e00:2::1)"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: iteration $i expected $want, got $got" >&2
    exit 1
  fi
done
echo "50x rapid RTM_NEWNEXTHOP replace passed with 0 route drops"

echo "=== [NH-4] Ordered rollback restores untouched proto 4 fallback ==="
ip -n "$NS_A" -6 route del fd7e:7e00:2::/48 proto 199 metric 512
ip -n "$NS_A" -6 route del fd7e:7e0f:2::/48 proto 199 metric 512
ip -n "$NS_A" nexthop del id 40002
[[ "$(route_get_dev fd7e:7e00:2::1)" == "wg-t1" ]] || { echo "FAIL: rollback did not restore proto 4 fallback"; exit 1; }
ip netns exec "$NS_A" ping -c 3 -i 0.05 -I vrf-c10 10.99.2.1 >/dev/null
echo "Ordered rollback to proto 4 fallback verified"

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
echo "NEXTHOP_REPLACE_ATOMICITY_PASSED"
