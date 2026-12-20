#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Rollback companion for setup-client-veth.sh (closes Mythos Stage 3 M11).
# Usage: ./teardown-client-veth.sh <wat|sjc|tyo|kix>
set -euo pipefail

ROLE="${1:-}"
NETNS="${NETNS:-srv6-lab}"
CLI_NS="${CLI_NS:-srv6-client}"
SC_NS="${SC_NS:-srv6-sc}"
USID_PREFIX="${USID_PREFIX:-fd7e:7e00}"
FULL_PREFIX="${FULL_PREFIX:-fd7e:7e0f}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi
if [[ ! "$CLI_NS" =~ ^srv6-client[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe CLI_NS='$CLI_NS'" >&2
  exit 1
fi
if [[ ! "$SC_NS" =~ ^srv6-sc[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe SC_NS='$SC_NS'" >&2
  exit 1
fi

case "$ROLE" in
  wat) NODE_ID=1 ;;
  sjc) NODE_ID=2 ;;
  tyo) NODE_ID=3 ;;
  kix) NODE_ID=4 ;;
  *)
    echo "Usage: $0 <wat|sjc|tyo|kix>" >&2
    exit 1
    ;;
esac

if [[ -e "/run/netns/${NETNS}" ]]; then
  ip -n "$NETNS" -6 route del "${USID_PREFIX}:${NODE_ID}:d020::/64" 2>/dev/null || true
  ip -n "$NETNS" -6 route del "${FULL_PREFIX}:${NODE_ID}::d020" 2>/dev/null || true
  ip -n "$NETNS" link del svc20 2>/dev/null || true
  ip -n "$NETNS" link del vrf-c20 2>/dev/null || true
  ip -n "$NETNS" link del veth-te 2>/dev/null || true

  if [[ "$ROLE" == "sjc" ]]; then
    ip -n "$NETNS" -6 route del "${FULL_PREFIX}:2::d050" 2>/dev/null || true
    ip -n "$NETNS" -6 route flush table 150 2>/dev/null || true
    ip -n "$NETNS" link del veth-sc-a 2>/dev/null || true
    ip -n "$NETNS" link del veth-sc-d 2>/dev/null || true
    ip -n "$NETNS" link del vrf-sc 2>/dev/null || true
  fi
fi

ip netns del "$CLI_NS" 2>/dev/null || true
if [[ "$ROLE" == "sjc" ]]; then
  ip netns del "$SC_NS" 2>/dev/null || true
fi

echo "Stage 3 client/multi-VRF/SC torn down cleanly on $ROLE"
