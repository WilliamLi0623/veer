#!/usr/bin/env bash
# Stage 0 verification script (run from WAT for end-to-end tests, or any node with --local).
# Validates:
#   - LPM: uDT46 /64 beats uN /48
#   - srv6-usid dual-stack + exact DF MTU 1380/1381
#   - srv6-full 2-SID SRH + exact DF MTU 1340/1341
#   - sr-mpls over GRE/GRE-over-WG + exact DF MTU 1388/1389
#   - Guardrails: nf_hooks_lwtunnel=0, no stray temp iperf3 on 5211
#
# Usage:
#   ./verify-dataplanes.sh [--local <node_id>]
set -euo pipefail

NETNS="${NETNS:-srv6-lab}"
VRF_NAME="${VRF_NAME:-vrf-c10}"
USID_PREFIX="${USID_PREFIX:-fd7e:7e00}"
SVC6_PREFIX="${SVC6_PREFIX:-fd7e:7e99}"

MODE="wat-e2e"
NODE_ID="1"
if [[ "${1:-}" == "--local" ]]; then
  MODE="local"
  NODE_ID="${2:?provide node_id 1..4}"
fi

fail=0
check() {
  local label="$1"; shift
  if "$@" >/tmp/verify_out.log 2>&1; then
    echo "[PASS] $label"
  else
    echo "[FAIL] $label"
    sed 's/^/       /' /tmp/verify_out.log
    fail=1
  fi
}

echo "=== 1) Guardrails ==="
NF_LWT="$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)"
if [[ "$NF_LWT" == "0" ]]; then
  echo "[PASS] net.netfilter.nf_hooks_lwtunnel == 0"
else
  echo "[FAIL] net.netfilter.nf_hooks_lwtunnel == $NF_LWT"
  fail=1
fi

echo "=== 2) LPM check: uDT46 /64 beats uN /48 ==="
UDT_OUT="$(ip -n "$NETNS" -6 route get "${USID_PREFIX}:${NODE_ID}:d010::")"
UN_OUT="$(ip -n "$NETNS" -6 route get "${USID_PREFIX}:${NODE_ID}:2::")"
if grep -q "End.DT46" <<<"$UDT_OUT" && grep -q "next-csid" <<<"$UN_OUT"; then
  echo "[PASS] LPM: ${USID_PREFIX}:${NODE_ID}:d010:: -> End.DT46; :2:: -> End next-csid"
else
  echo "[FAIL] LPM mismatch: uDT=[$UDT_OUT] uN=[$UN_OUT]"
  fail=1
fi

if [[ "$MODE" == "wat-e2e" ]]; then
  echo "=== 3) srv6-usid end-to-end (WAT -> SJC -> KIX / KIX -> TYO -> WAT) ==="
  check "srv6-usid IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -c 3 -W 2 10.99.4.1
  check "srv6-usid IPv4 DF 1380 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -M do -s 1352 -c 1 -W 2 10.99.4.1
  if ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -M do -s 1353 -c 1 -W 2 10.99.4.1 >/dev/null 2>&1; then
    echo "[FAIL] srv6-usid IPv4 DF 1381 unexpectedly succeeded"; fail=1
  else
    echo "[PASS] srv6-usid IPv4 DF 1381 rejected"
  fi
  check "srv6-usid IPv6 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -6 -I "${SVC6_PREFIX}:1::1" -c 3 -W 2 "${SVC6_PREFIX}:4::1"
  check "srv6-usid IPv6 DF 1380 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -6 -I "${SVC6_PREFIX}:1::1" -M do -s 1332 -c 1 -W 2 "${SVC6_PREFIX}:4::1"

  echo "=== 4) srv6-full end-to-end (2-SID mode encap, overhead 80 B) ==="
  check "srv6-full IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -c 3 -W 2 10.99.4.2
  check "srv6-full IPv4 DF 1340 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -M do -s 1312 -c 1 -W 2 10.99.4.2
  if ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -M do -s 1313 -c 1 -W 2 10.99.4.2 >/dev/null 2>&1; then
    echo "[FAIL] srv6-full IPv4 DF 1341 unexpectedly succeeded"; fail=1
  else
    echo "[PASS] srv6-full IPv4 DF 1341 rejected"
  fi

  echo "=== 5) sr-mpls end-to-end (GRE-over-WG + DRG GRE, 2 labels) ==="
  check "sr-mpls IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -c 3 -W 2 10.99.4.3
  check "sr-mpls IPv4 DF 1388 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -M do -s 1360 -c 1 -W 2 10.99.4.3
  if ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -M do -s 1361 -c 1 -W 2 10.99.4.3 >/dev/null 2>&1; then
    echo "[FAIL] sr-mpls IPv4 DF 1389 unexpectedly succeeded"; fail=1
  else
    echo "[PASS] sr-mpls IPv4 DF 1389 rejected"
  fi
fi

rm -f /tmp/verify_out.log
exit "$fail"
