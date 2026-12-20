#!/usr/bin/env bash
# Stage 0 verification script (run from WAT for end-to-end checks, or any node with --local).
# Validates:
#   - Guardrails: nf_hooks_lwtunnel=0, no stray temp iperf3 on 5211, prod-net/tailscale present
#   - LPM coexistence: uDT46 /64 -> End.DT46, uN /48 -> End next-csid
#   - seg6local counter increment (not just route get text)
#   - srv6-usid dual-stack + exact EMSGSIZE DF MTU 1380/1381 (asserts "Message too long")
#   - srv6-full 2-SID mode encap + exact EMSGSIZE DF MTU 1340/1341
#   - sr-mpls over GRE/GRE-over-WG + exact EMSGSIZE DF MTU 1388/1389
#
# Usage:
#   ./verify-dataplanes.sh [--env <stage0.env>] [--local <node_id>]
set -euo pipefail

NETNS="${NETNS:-srv6-lab}"
VRF_NAME="${VRF_NAME:-vrf-c10}"
USID_PREFIX="${USID_PREFIX:-fd7e:7e00}"
SVC6_PREFIX="${SVC6_PREFIX:-fd7e:7e99}"
MODE="wat-e2e"
NODE_ID="1"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env)
      ENV_FILE="$2"
      # shellcheck disable=SC1090
      source "$ENV_FILE"
      shift 2
      ;;
    --local)
      MODE="local"
      NODE_ID="$2"
      shift 2
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 1
      ;;
  esac
done

TMP_LOG="$(mktemp)"
trap 'rm -f "$TMP_LOG"' EXIT

fail=0
check() {
  local label="$1"; shift
  if "$@" >"$TMP_LOG" 2>&1; then
    echo "[PASS] $label"
  else
    echo "[FAIL] $label"
    sed 's/^/       /' "$TMP_LOG"
    fail=1
  fi
}

check_emsgsize() {
  local label="$1"; shift
  set +e
  "$@" >"$TMP_LOG" 2>&1
  local rc=$?
  set -e
  if [[ "$rc" -ne 0 ]] && grep -qiE "Message too long|Packet too big|Frag needed" "$TMP_LOG"; then
    echo "[PASS] $label (EMSGSIZE)"
  else
    echo "[FAIL] $label (rc=$rc; did not observe EMSGSIZE/PTB)"
    sed 's/^/       /' "$TMP_LOG"
    fail=1
  fi
}

get_seg6_pkts() {
  local prefix="$1"
  ip -n "$NETNS" -6 -s route show "$prefix" | awk '{for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}'
}

echo "=== 1) Guardrails ==="
NF_LWT="$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)"
if [[ "$NF_LWT" == "0" ]]; then
  echo "[PASS] net.netfilter.nf_hooks_lwtunnel == 0"
else
  echo "[FAIL] net.netfilter.nf_hooks_lwtunnel == $NF_LWT"; fail=1
fi

if pgrep -af 'iperf3.*5211' >/dev/null 2>&1; then
  echo "[FAIL] stray temp iperf3 listener/client on port 5211 detected"; fail=1
else
  echo "[PASS] no stray temp iperf3 on port 5211"
fi

if command -v tailscale >/dev/null 2>&1; then
  if tailscale status --self >/dev/null 2>&1; then
    echo "[PASS] tailscale healthy"
  else
    echo "[FAIL] tailscale status --self failed"; fail=1
  fi
fi

if [[ -e /run/netns/prod-net ]]; then
  if [[ -S /run/bird/bird.ctl ]]; then
    BAD_BGP="$(ip netns exec prod-net birdc -s /run/bird/bird.ctl show protocols | awk '$2=="BGP" && $6!="Established" {print $1}')"
    if [[ -z "$BAD_BGP" ]]; then
      echo "[PASS] prod-net BGP sessions all Established"
    else
      echo "[FAIL] prod-net BGP session(s) not Established: $BAD_BGP"; fail=1
    fi
  fi
fi

echo "=== 2) LPM check: uDT46 /64 beats uN /48 ==="
UDT_OUT="$(ip -n "$NETNS" -6 route get "${USID_PREFIX}:${NODE_ID}:d010::")"
UN_OUT="$(ip -n "$NETNS" -6 route get "${USID_PREFIX}:${NODE_ID}:2::")"
if grep -q "End.DT46" <<<"$UDT_OUT" && grep -q "next-csid" <<<"$UN_OUT"; then
  echo "[PASS] LPM: ${USID_PREFIX}:${NODE_ID}:d010:: -> End.DT46; :2:: -> End next-csid"
else
  echo "[FAIL] LPM mismatch: uDT=[$UDT_OUT] uN=[$UN_OUT]"; fail=1
fi

if [[ "$MODE" == "wat-e2e" ]]; then
  if ! ip -n "$NETNS" addr show dev svc10 2>/dev/null | grep -q "10.99.1.1/"; then
    echo "[FAIL] wat-e2e mode must be run on WAT (missing 10.99.1.1 on svc10)"; exit 1
  fi

  PKTS_BEFORE="$(get_seg6_pkts "${USID_PREFIX}:1:d010::/64" || echo 0)"
  PKTS_BEFORE="${PKTS_BEFORE:-0}"

  echo "=== 3) srv6-usid end-to-end (compensated mtu 1444 -> inner 1380) ==="
  check "srv6-usid IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -c 3 -W 2 10.99.4.1
  check "srv6-usid IPv4 DF 1380 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -M do -s 1352 -c 1 -W 2 10.99.4.1
  check_emsgsize "srv6-usid IPv4 DF 1381 rejected" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.1 -M do -s 1353 -c 1 -W 2 10.99.4.1
  check "srv6-usid IPv6 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -6 -I "${SVC6_PREFIX}:1::1" -c 3 -W 2 "${SVC6_PREFIX}:4::1"
  check "srv6-usid IPv6 DF 1380 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -6 -I "${SVC6_PREFIX}:1::1" -M do -s 1332 -c 1 -W 2 "${SVC6_PREFIX}:4::1"
  check_emsgsize "srv6-usid IPv6 DF 1381 rejected" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -6 -I "${SVC6_PREFIX}:1::1" -M do -s 1333 -c 1 -W 2 "${SVC6_PREFIX}:4::1"

  PKTS_AFTER="$(get_seg6_pkts "${USID_PREFIX}:1:d010::/64" || echo 0)"
  PKTS_AFTER="${PKTS_AFTER:-0}"
  if (( PKTS_AFTER > PKTS_BEFORE )); then
    echo "[PASS] seg6local End.DT46 counter incremented ($PKTS_BEFORE -> $PKTS_AFTER)"
  else
    echo "[FAIL] seg6local End.DT46 counter did not increment ($PKTS_BEFORE -> $PKTS_AFTER)"; fail=1
  fi

  echo "=== 4) srv6-full end-to-end (2-SID mode encap, compensated mtu 1420 -> inner 1340) ==="
  check "srv6-full IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -c 3 -W 2 10.99.4.2
  check "srv6-full IPv4 DF 1340 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -M do -s 1312 -c 1 -W 2 10.99.4.2
  check_emsgsize "srv6-full IPv4 DF 1341 rejected" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.2 -M do -s 1313 -c 1 -W 2 10.99.4.2

  echo "=== 5) sr-mpls end-to-end (GRE-over-WG + DRG GRE, 2 labels -> inner 1388) ==="
  check "sr-mpls IPv4 ping" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -c 3 -W 2 10.99.4.3
  check "sr-mpls IPv4 DF 1388 PASS" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -M do -s 1360 -c 1 -W 2 10.99.4.3
  check_emsgsize "sr-mpls IPv4 DF 1389 rejected" ip netns exec "$NETNS" ip vrf exec "$VRF_NAME" ping -I 10.99.1.3 -M do -s 1361 -c 1 -W 2 10.99.4.3
fi

exit "$fail"
