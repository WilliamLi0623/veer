#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Loads & attaches the Route C L2 pseudowire TCX ingress encapsulator (`te_l2_pw.bpf.o`)
# strictly inside an allowlisted isolated network namespace (`srv6-lab*` or `te<digits>`).
#
# Usage:
#   sudo ./scripts/ebpf/attach-l2pw.sh <ac_iface> [ac_iface2 ...]
# Env overrides:
#   NETNS=srv6-lab PIN_ROOT=/sys/fs/bpf/te_l2pw BPF_DIR=/usr/lib/veer
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <ac_iface> [ac_iface2 ...]" >&2
  exit 2
fi
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

NETNS="${NETNS:-srv6-lab}"
PIN_ROOT="${PIN_ROOT:-/sys/fs/bpf/te_l2pw}"
if [[ -n "${BPF_DIR:-}" ]]; then
  :
elif [[ -d /usr/local/lib/veer && -f /usr/local/lib/veer/te_l2_pw.bpf.o ]]; then
  BPF_DIR="/usr/local/lib/veer"
else
  BPF_DIR="/usr/lib/veer"
fi

if [[ ! "$NETNS" =~ ^(srv6-lab[a-z0-9-]*|te[0-9]+)$ ]]; then
  echo "ERROR: refusing unsafe NETNS='${NETNS}'" >&2
  exit 1
fi
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel is non-zero; refusing to proceed" >&2
  exit 1
fi
if [[ ! -f "${BPF_DIR}/te_l2_pw.bpf.o" ]]; then
  echo "ERROR: missing ${BPF_DIR}/te_l2_pw.bpf.o" >&2
  exit 1
fi

# Cleanly detach any previous te_l2_pw_encap links on target ACs before loading.
for dev in "$@"; do
  nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_ingress dev "$dev" 2>/dev/null || true
done
rm -rf "${PIN_ROOT}/progs" "${PIN_ROOT}/maps"
mkdir -p "${PIN_ROOT}/progs" "${PIN_ROOT}/maps"

# Load TCX program and pin `te_l2_pw_map` + `te_l2_pw_stats` under ${PIN_ROOT}/maps.
# Memlock is charged to this loader process (`bpftool`), never to `veerd`'s memcg.
bpftool prog loadall "${BPF_DIR}/te_l2_pw.bpf.o" "${PIN_ROOT}/progs" \
  type tc pinmaps "${PIN_ROOT}/maps"

for dev in "$@"; do
  if ! ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    echo "ERROR: AC interface '${dev}' not found in netns '${NETNS}'" >&2
    exit 1
  fi
  nsenter --net="/run/netns/${NETNS}" bpftool net attach tcx_ingress \
    pinned "${PIN_ROOT}/progs/te_l2_pw_encap" dev "$dev"
done

echo "te_l2_pw attached in netns=${NETNS} pin_root=${PIN_ROOT} acs=($*)"
