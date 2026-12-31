#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Cleanly detaches all eBPF programs (TCX + End.BPF), removes pinned maps,
# and VERIFIES zero residual attachments.
#
# Usage: ./teardown-ebpf.sh <wat|sjc|tyo|kix>
set -euo pipefail

ROLE="${1:-}"
NETNS="${NETNS:-srv6-lab}"
PIN_ROOT="${PIN_ROOT:-/sys/fs/bpf/te_stage3}"
FULL_PREFIX="${FULL_PREFIX:-fd7e:7e0f}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi

if [[ ! "$PIN_ROOT" =~ ^/sys/fs/bpf/te_[a-z0-9_]+$ ]]; then
  echo "ERROR: refusing PIN_ROOT='$PIN_ROOT' (expected /sys/fs/bpf/te_<name>)" >&2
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

exec 9> /run/veer-attach-ebpf.lock
flock -n 9 || { echo "ERROR: another attach-ebpf.sh or teardown-ebpf.sh is running" >&2; exit 1; }

if [[ -e "/run/netns/${NETNS}" ]]; then
  nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_ingress dev veth-te 2>/dev/null || true
  for dev in "${TUN_DEVS[@]}"; do
    nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_egress dev "$dev" 2>/dev/null || true
  done
  ip -n "$NETNS" -6 route del "${FULL_PREFIX}:${NODE_ID}::b0f0" 2>/dev/null || true

  # Verify zero residual TCX programs remain attached.
  rem="$(nsenter --net="/run/netns/${NETNS}" bpftool net show 2>/dev/null | grep -E 'te_tc_classify_eth|te_tc_oif_counter_l3' || true)"
  if [[ -n "$rem" ]]; then
    echo "ERROR: residual TCX eBPF programs still attached on $ROLE:" >&2
    echo "$rem" >&2
    exit 1
  fi
fi

rm -rf "$PIN_ROOT" "${PIN_ROOT}_next" "${PIN_ROOT}_prev" "${PIN_ROOT}_old"
rm -f /sys/fs/bpf/tc/globals/end_bpf_stats /sys/fs/bpf/ip/globals/end_bpf_stats 2>/dev/null || true
echo "eBPF detached and verified clean on $ROLE"
