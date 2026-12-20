#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Temporary RPS measurement helper — sets RPS on an interface inside host netns,
# measures softirq CPU% + bpf_stats ns/pkt, and restores original rps_cpus & bpf_stats on exit.
# Usage: ./enable-rps.sh <iface> [cpu_mask_hex=3] [measure_seconds=5]
set -euo pipefail

IFACE="${1:-}"
MASK="${2:-3}"
DUR="${3:-5}"

if [[ -z "$IFACE" ]]; then
  echo "Usage: $0 <iface> [cpu_mask_hex=3] [measure_seconds=5]" >&2
  exit 1
fi
if [[ ! "$MASK" =~ ^[0-9a-fA-F,]+$ ]]; then
  echo "ERROR: cpu_mask_hex must be hexadecimal (comma-separated allowed for >32 CPUs; got '$MASK')" >&2
  exit 1
fi

SAVED_MASKS=()
PREV_BPF="$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)"
cleanup() {
  sysctl -q -w "kernel.bpf_stats_enabled=${PREV_BPF}" 2>/dev/null || true
  for entry in "${SAVED_MASKS[@]:-}"; do
    [[ -n "$entry" ]] || continue
    local qpath="${entry%%:*}" qval="${entry#*:}"
    echo "$qval" > "$qpath" 2>/dev/null || true
  done
}
trap cleanup EXIT

for q in /sys/class/net/"$IFACE"/queues/rx-*/rps_cpus; do
  [[ -e "$q" ]] || continue
  SAVED_MASKS+=("$q:$(cat "$q")")
  echo "$MASK" > "$q"
  echo "Set $q = $MASK"
done

if command -v mpstat >/dev/null 2>&1; then
  echo "=== mpstat -P ALL $DUR 1 ==="
  mpstat -P ALL "$DUR" 1
fi

echo "=== Optional kernel.bpf_stats_enabled measurement ==="
sysctl -q -w kernel.bpf_stats_enabled=1
sleep "$DUR"
bpftool prog show | grep -E 'te_tc_|xdp_' -A 1 || true
