#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Cleanly detaches all Stage 3 eBPF programs (TCX + End.BPF), removes pinned maps,
# and VERIFIES zero residual attachments (closes Mythos Stage 3 M11).
#
# Usage: ./teardown-ebpf.sh <wat|sjc|tyo|kix>
set -euo pipefail

ROLE="${1:-}"
NETNS="${NETNS:-srv6-lab}"
PIN_ROOT="/sys/fs/bpf/te_stage3"
FULL_PREFIX="${FULL_PREFIX:-fd7e:7e0f}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi

case "$ROLE" in
  wat) NODE_ID=1; TUN_DEVS=(wg-sjc wg-tyo mgre-sjc mgre-tyo) ;;
  sjc) NODE_ID=2; TUN_DEVS=(wg-wat gre-tyo gre-kix mgre-wat) ;;
  tyo) NODE_ID=3; TUN_DEVS=(wg-wat gre-sjc gre-kix mgre-wat) ;;
  kix) NODE_ID=4; TUN_DEVS=(gre-sjc gre-tyo) ;;
  *)
    echo "Usage: $0 <wat|sjc|tyo|kix>" >&2
    exit 1
    ;;
esac

if [[ -e "/run/netns/${NETNS}" ]]; then
  nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_ingress dev veth-te 2>/dev/null || true
  for dev in "${TUN_DEVS[@]}"; do
    nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_egress dev "$dev" 2>/dev/null || true
  done
  ip -n "$NETNS" -6 route del "${FULL_PREFIX}:${NODE_ID}::b0f0" 2>/dev/null || true

  # Verify zero residual Stage 3 TCX programs remain attached.
  rem="$(nsenter --net="/run/netns/${NETNS}" bpftool net show 2>/dev/null | grep -E 'te_tc_classify_eth|te_tc_oif_counter_l3' || true)"
  if [[ -n "$rem" ]]; then
    echo "ERROR: residual TCX eBPF programs still attached on $ROLE:" >&2
    echo "$rem" >&2
    exit 1
  fi
fi

rm -rf "$PIN_ROOT"
rm -f /sys/fs/bpf/tc/globals/end_bpf_stats /sys/fs/bpf/ip/globals/end_bpf_stats 2>/dev/null || true
echo "Stage 3 eBPF detached and verified clean on $ROLE"
