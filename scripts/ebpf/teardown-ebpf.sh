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

# One run at a time per namespace (the hooks) and per pin directory.
exec 9> "/run/veer-ebpf-ns-${NETNS}.lock" 7> "/run/veer-ebpf-pins-${PIN_ROOT##*/}.lock"
{ flock -n 9 && flock -n 7; } || { echo "ERROR: another attach-ebpf.sh or teardown-ebpf.sh is running for $NETNS or $PIN_ROOT" >&2; exit 1; }

netns_bpftool() { nsenter --net="/run/netns/${NETNS}" bpftool "$@"; }

# Program ids on one TCX hook, first to run first. Fails on a program that is not ours: bpftool
# detaches by position, so it could take that one off instead.
hook_ids() { # hook_ids <ingress|egress> <dev>
  netns_bpftool -j net show dev "$2" | python3 -c '
import json, sys
kind = "tcx/" + sys.argv[1]
for block in json.load(sys.stdin):
    for p in block.get("tc", []):
        if p.get("kind") != kind or p.get("devname", sys.argv[2]) != sys.argv[2]:
            continue
        # The kernel keeps 15 characters of a name; bpftool shows the full one when it has BTF.
        if not p.get("name", "").startswith(("te_tc_classify_", "te_tc_oif_count")):
            sys.exit("ERROR: foreign program %r on %s %s" % (p.get("name"), sys.argv[2], kind))
        print(p["prog_id"])
' "$1" "$2"
}

# Takes every program of ours off a hook (an interrupted reload can leave two). A hook that also
# carries a program of another origin is left as it is, and the other hooks are still cleared.
clear_hook() { # clear_hook <ingress|egress> <dev>
  local ids id
  ip -n "$NETNS" link show "$2" >/dev/null 2>&1 || return 0
  if ! ids="$(hook_ids "$1" "$2")"; then
    echo "WARN: leaving $2 $1 alone" >&2
    return 0
  fi
  for id in $ids; do netns_bpftool net detach "tcx_$1" dev "$2" || true; done
}

if [[ -e "/run/netns/${NETNS}" ]]; then
  clear_hook ingress veth-te
  for dev in "${TUN_DEVS[@]}"; do
    clear_hook egress "$dev"
  done
  ip -n "$NETNS" -6 route del "${FULL_PREFIX}:${NODE_ID}::b0f0" 2>/dev/null || true

  # Verify zero residual TCX programs remain attached.
  rem="$(nsenter --net="/run/netns/${NETNS}" bpftool net show 2>/dev/null | grep -E 'te_tc_classify_|te_tc_oif_count' || true)"
  if [[ -n "$rem" ]]; then
    echo "ERROR: residual TCX eBPF programs still attached on $ROLE:" >&2
    echo "$rem" >&2
    exit 1
  fi
fi

rm -rf "$PIN_ROOT" "${PIN_ROOT}_next" "${PIN_ROOT}_prev" "${PIN_ROOT}_old"
rm -f /sys/fs/bpf/tc/globals/end_bpf_stats /sys/fs/bpf/ip/globals/end_bpf_stats 2>/dev/null || true
echo "eBPF detached and verified clean on $ROLE"
