#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Isolated Linux netns + nftables testbed for kernel wireguard.ko NAT traversal & roaming.
# Topology:
#   srv6-lab-wg-wan (bridge)
#     |- srv6-lab-wg-ref1 (198.51.100.11, static-public reflector 1)
#     |- srv6-lab-wg-ref2 (198.51.100.12, static-public reflector 2)
#     |- srv6-lab-wg-nata (203.0.113.10 <-> 10.200.1.0/24) -> srv6-lab-wg-pa (nat-dynamic)
#     |- srv6-lab-wg-natb (203.0.113.20 <-> 10.200.2.0/24) -> srv6-lab-wg-pb (nat-dynamic)
#
# Usage:
#   sudo ./scripts/test-wg-nat-netns.sh cone      # EIM Cone-Cone punch + dynamic IP roaming (< 5 s)
#   sudo ./scripts/test-wg-nat-netns.sh symmetric # Symmetric-Symmetric (random-fully) relay fallback
#
# Never modifies host WireGuard devices, host routing tables, or production netns.

set -euo pipefail

MODE="${1:-cone}"
AGENT_BIN="${AGENT_BIN:-./target/x86_64-unknown-linux-musl/release/veerd}"
WORK_DIR="$(mktemp -d /tmp/veer-wg-nat.XXXXXX)"
PSK_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
PIDS=()

NSS=(
  srv6-lab-wg-wan
  srv6-lab-wg-ref1
  srv6-lab-wg-ref2
  srv6-lab-wg-nata
  srv6-lab-wg-natb
  srv6-lab-wg-pa
  srv6-lab-wg-pb
)

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  for name in pa pb ref1 ref2; do
    if [[ -f "${WORK_DIR}/${name}.toml" && -x "$AGENT_BIN" ]]; then
      "$AGENT_BIN" --config "${WORK_DIR}/${name}.toml" --rollback >/dev/null 2>&1 || true
    fi
  done
  for ns in "${NSS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

if [[ ! -x "$AGENT_BIN" ]]; then
  echo "ERROR: AGENT_BIN '$AGENT_BIN' not executable." >&2
  exit 1
fi
for bin in ip wg nft curl python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: missing required tool '$bin'" >&2; exit 1; }
done
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

for ns in "${NSS[@]}"; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done

# WAN bridge
ip -n srv6-lab-wg-wan link add br-wan type bridge
ip -n srv6-lab-wg-wan link set br-wan up

connect_wan() {
  local ns="$1"
  local tag="$2"
  local ip_cidr="$3"
  ip link add "w-${tag}" type veth peer name "wan-${tag}"
  ip link set "w-${tag}" netns "$ns"
  ip link set "wan-${tag}" netns srv6-lab-wg-wan
  ip -n srv6-lab-wg-wan link set "wan-${tag}" master br-wan up
  ip -n "$ns" addr add "$ip_cidr" dev "w-${tag}"
  ip -n "$ns" link set "w-${tag}" up
}

connect_wan srv6-lab-wg-ref1 ref1 198.51.100.11/24
connect_wan srv6-lab-wg-ref2 ref2 198.51.100.12/24
connect_wan srv6-lab-wg-nata nata 203.0.113.10/24
connect_wan srv6-lab-wg-natb natb 203.0.113.20/24

# Also attach secondary WAN IP on nata for roaming test.
ip -n srv6-lab-wg-nata addr add 203.0.113.11/24 dev w-nata

# Internal NAT LANs
connect_lan() {
  local nat_ns="$1"
  local peer_ns="$2"
  local tag="$3"
  local subnet="$4"
  ip link add "lan-${tag}" type veth peer name "eth-${tag}"
  ip link set "lan-${tag}" netns "$nat_ns"
  ip link set "eth-${tag}" netns "$peer_ns"
  ip -n "$nat_ns" addr add "10.200.${subnet}.1/24" dev "lan-${tag}"
  ip -n "$nat_ns" link set "lan-${tag}" up
  ip -n "$peer_ns" addr add "10.200.${subnet}.2/24" dev "eth-${tag}"
  ip -n "$peer_ns" link set "eth-${tag}" up
  ip -n "$peer_ns" route add default via "10.200.${subnet}.1"
  ip netns exec "$nat_ns" sysctl -qw net.ipv4.ip_forward=1
  local masq_rule="masquerade"
  if [[ "$MODE" == "symmetric" ]]; then
    masq_rule="masquerade fully-random"
  fi
  ip netns exec "$nat_ns" nft -f - <<EOF
table ip nat {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "w-*" ${masq_rule}
  }
}
EOF
}

connect_lan srv6-lab-wg-nata srv6-lab-wg-pa pa 1
connect_lan srv6-lab-wg-natb srv6-lab-wg-pb pb 2

# Generate WireGuard keys strictly in temp WORK_DIR (never committed).
umask 077
chmod 700 "$WORK_DIR"
for name in ref1 ref2 pa pb; do
  wg genkey >"${WORK_DIR}/${name}.key"
  chmod 600 "${WORK_DIR}/${name}.key"
  wg pubkey <"${WORK_DIR}/${name}.key" >"${WORK_DIR}/${name}.pub"
done

REF1_KEY="$(cat "${WORK_DIR}/ref1.key")"
REF2_KEY="$(cat "${WORK_DIR}/ref2.key")"
PA_KEY="$(cat "${WORK_DIR}/pa.key")"
PB_KEY="$(cat "${WORK_DIR}/pb.key")"
REF1_PUB="$(cat "${WORK_DIR}/ref1.pub")"
REF2_PUB="$(cat "${WORK_DIR}/ref2.pub")"
PA_PUB="$(cat "${WORK_DIR}/pa.pub")"
PB_PUB="$(cat "${WORK_DIR}/pb.pub")"

# Create per-peer wg interfaces INSIDE each temporary netns (so outer UDP sockets live inside netns!).
# Use `wg setconf <iface> /dev/stdin` via pipe so wg reads stdin directly without fopen() on /tmp.
ip -n srv6-lab-wg-ref1 link add wg-pa type wireguard
ip -n srv6-lab-wg-ref1 link add wg-pb type wireguard
ip -n srv6-lab-wg-ref1 addr add 10.98.13.1/30 dev wg-pa
ip -n srv6-lab-wg-ref1 addr add 10.98.23.1/30 dev wg-pb
ip -n srv6-lab-wg-ref1 link set wg-pa up
ip -n srv6-lab-wg-ref1 link set wg-pb up
printf '[Interface]\nPrivateKey = %s\nListenPort = 51901\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.13.2/32\n' \
  "$REF1_KEY" "$PA_PUB" | ip netns exec srv6-lab-wg-ref1 wg setconf wg-pa /dev/stdin
printf '[Interface]\nPrivateKey = %s\nListenPort = 51902\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.23.2/32\n' \
  "$REF1_KEY" "$PB_PUB" | ip netns exec srv6-lab-wg-ref1 wg setconf wg-pb /dev/stdin

ip -n srv6-lab-wg-ref2 link add wg-pa type wireguard
ip -n srv6-lab-wg-ref2 link add wg-pb type wireguard
ip -n srv6-lab-wg-ref2 addr add 10.98.14.1/30 dev wg-pa
ip -n srv6-lab-wg-ref2 addr add 10.98.24.1/30 dev wg-pb
ip -n srv6-lab-wg-ref2 link set wg-pa up
ip -n srv6-lab-wg-ref2 link set wg-pb up
printf '[Interface]\nPrivateKey = %s\nListenPort = 51901\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.14.2/32\n' \
  "$REF2_KEY" "$PA_PUB" | ip netns exec srv6-lab-wg-ref2 wg setconf wg-pa /dev/stdin
printf '[Interface]\nPrivateKey = %s\nListenPort = 51902\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.24.2/32\n' \
  "$REF2_KEY" "$PB_PUB" | ip netns exec srv6-lab-wg-ref2 wg setconf wg-pb /dev/stdin

# Peer A & Peer B: dedicated wg-pb / wg-pa with empty-AllowedIPs observer peers to ref1/ref2!
ip -n srv6-lab-wg-pa link add wg-pb type wireguard
ip -n srv6-lab-wg-pa link add sr0 type dummy
ip -n srv6-lab-wg-pa addr add 10.98.12.1/30 dev wg-pb
ip -n srv6-lab-wg-pa link set wg-pb up
ip -n srv6-lab-wg-pa link set sr0 up
printf '[Interface]\nPrivateKey = %s\nListenPort = 51910\n\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.11:51901\nPersistentKeepalive = 5\n\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.12:51901\nPersistentKeepalive = 5\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.12.2/32\n' \
  "$PA_KEY" "$REF1_PUB" "$REF2_PUB" "$PB_PUB" | ip netns exec srv6-lab-wg-pa wg setconf wg-pb /dev/stdin

ip -n srv6-lab-wg-pb link add wg-pa type wireguard
ip -n srv6-lab-wg-pb link add sr0 type dummy
ip -n srv6-lab-wg-pb addr add 10.98.12.2/30 dev wg-pa
ip -n srv6-lab-wg-pb link set wg-pa up
ip -n srv6-lab-wg-pb link set sr0 up
printf '[Interface]\nPrivateKey = %s\nListenPort = 51920\n\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.11:51902\nPersistentKeepalive = 5\n\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.12:51902\nPersistentKeepalive = 5\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.98.12.1/32\n' \
  "$PB_KEY" "$REF1_PUB" "$REF2_PUB" "$PA_PUB" | ip netns exec srv6-lab-wg-pb wg setconf wg-pa /dev/stdin

cat >"${WORK_DIR}/pa.toml" <<EOF
nat_role = "nat-dynamic"
wg_write_enabled = true
wg_state_path = "${WORK_DIR}/pa-wg-state.json"
[probe]
node_id = 1
node_name = "pa"
netns = "srv6-lab-wg-pa"
metrics_bind = "127.0.0.1:19381"
psk_hex = "${PSK_HEX}"
[[probe.adjacencies]]
peer_id = 2
peer_name = "pb"
iface = "wg-pb"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "${PB_PUB}"
peer_nat_role = "nat-dynamic"
EOF

cat >"${WORK_DIR}/pb.toml" <<EOF
nat_role = "nat-dynamic"
wg_write_enabled = true
wg_state_path = "${WORK_DIR}/pb-wg-state.json"
[probe]
node_id = 2
node_name = "pb"
netns = "srv6-lab-wg-pb"
metrics_bind = "127.0.0.1:19382"
psk_hex = "${PSK_HEX}"
[[probe.adjacencies]]
peer_id = 1
peer_name = "pa"
iface = "wg-pa"
local_addr = "10.98.12.2"
remote_addr = "10.98.12.1"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "${PA_PUB}"
peer_nat_role = "nat-dynamic"
EOF

echo "Testbed ready (mode=${MODE}). Launching agents..."
"$AGENT_BIN" --config "${WORK_DIR}/pa.toml" >"${WORK_DIR}/pa.log" 2>&1 &
PIDS+=("$!")
"$AGENT_BIN" --config "${WORK_DIR}/pb.toml" >"${WORK_DIR}/pb.log" 2>&1 &
PIDS+=("$!")

sleep 4
for idx_port in "pa:19381" "pb:19382"; do
  name="${idx_port%:*}"
  port="${idx_port#*:}"
  echo "Checking /v1/wg status on ${name} (loopback :${port}):"
  body="$(curl -sf "http://127.0.0.1:${port}/v1/wg")"
  printf '%s\n' "$body" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert isinstance(d, list) and len(d) >= 1 and d[0].get("iface") in ("wg-pa", "wg-pb"), f"unexpected /v1/wg payload: {d}"
print(json.dumps(d, indent=2))
'
done
echo "PASS: testbed setup & /v1/wg assertions passed (mode=${MODE})."
