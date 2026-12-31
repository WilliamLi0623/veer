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
for tool in bpftool nsenter flock awk ip; do
  command -v "$tool" >/dev/null || { echo "ERROR: missing $tool" >&2; exit 1; }
done
exec 9> "/run/veer-ebpf-ns-${NETNS}.lock" 7> "/run/veer-ebpf-pins-${PIN_ROOT##*/}.lock"
{ flock -n 9 && flock -n 7; } || { echo "ERROR: another attach-ebpf.sh or teardown-ebpf.sh is running for $NETNS or $PIN_ROOT" >&2; exit 1; }
# veerd and veerctl lock the maps directory itself while they write.
lock_maps() {
  [[ -d "${PIN_ROOT}/maps" ]] || return 0
  exec 8< "${PIN_ROOT}/maps"
  local i
  for ((i = 0; i < 50; i++)); do # BusyBox flock has no -w
    if flock -n 8; then return 0; fi
    sleep 0.1
  done
  echo "ERROR: veerd or veerctl is updating ${PIN_ROOT}/maps; retry the teardown" >&2
  exit 1
}
lock_maps

netns_bpftool() { nsenter --net="/run/netns/${NETNS}" bpftool "$@"; }

# Program ids on one TCX hook, first to run first. Status 3: the hook also carries a program of
# another origin. bpftool detaches by position, so it could take that one off instead of ours.
hook_ids() { # hook_ids <ingress|egress> <dev>
  local out
  out="$(netns_bpftool net show dev "$2")" || return 1
  # A line reads "veth-te(3) tcx/ingress te_tc_classify_eth prog_id 46 ...". The kernel keeps 15
  # characters of a name; bpftool shows the full one when it has BTF.
  awk -v kind="tcx/$1" -v dev="$2" '
    $2 == kind && index($1, dev "(") == 1 {
      if ($3 !~ /^te_tc_(classify_|oif_count)/) { print "foreign program " $3 " on " dev " " kind > "/dev/stderr"; exit 3 }
      id = ""
      for (i = 4; i < NF; i++) if ($i == "prog_id" || $i == "id") { id = $(i + 1); break }
      if (id !~ /^[0-9]+$/) { print "cannot read: " $0 > "/dev/stderr"; exit 1 }
      print id
    }' <<< "$out"
}

# Takes every program of ours off a hook (an interrupted reload can leave two). A hook that also
# carries a program of another origin is left as it is, and the other hooks are still cleared.
FOREIGN=0
clear_hook() { # clear_hook <ingress|egress> <dev>
  local ids id rc=0
  ip -n "$NETNS" link show "$2" >/dev/null 2>&1 || return 0
  ids="$(hook_ids "$1" "$2")" || rc=$?
  if (( rc == 3 )); then
    echo "WARN: leaving $2 $1 as it is" >&2
    FOREIGN=1
    return 0
  fi
  (( rc == 0 )) || { echo "ERROR: cannot list the programs on $2 $1" >&2; return 1; }
  for id in $ids; do netns_bpftool net detach "tcx_$1" dev "$2" || true; done
}

if [[ -e "/run/netns/${NETNS}" ]]; then
  clear_hook ingress veth-te
  for dev in "${TUN_DEVS[@]}"; do
    clear_hook egress "$dev"
  done
  ip -n "$NETNS" -6 route del "${FULL_PREFIX}:${NODE_ID}::b0f0" 2>/dev/null || true

  # Verify zero residual TCX programs remain attached.
  shown="$(netns_bpftool net show)"
  rem="$(grep -E 'te_tc_classify_|te_tc_oif_count' <<< "$shown" || true)"
  if [[ -n "$rem" ]]; then
    echo "ERROR: residual TCX eBPF programs still attached on $ROLE:" >&2
    echo "$rem" >&2
    exit 1
  fi
fi

rm -rf "$PIN_ROOT" "${PIN_ROOT}_next" "${PIN_ROOT}_prev" "${PIN_ROOT}_old"
rm -f /sys/fs/bpf/tc/globals/end_bpf_stats /sys/fs/bpf/ip/globals/end_bpf_stats 2>/dev/null || true
if (( FOREIGN == 1 )); then
  echo "eBPF programs of veer detached on $ROLE; programs of another origin were left attached"
else
  echo "eBPF detached and verified clean on $ROLE"
fi
