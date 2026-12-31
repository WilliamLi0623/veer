#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Loads & attaches the Route C L2 pseudowire TCX ingress encapsulator (`te_l2_pw.bpf.o`)
# strictly inside an allowlisted isolated network namespace (`srv6-lab*` or `te<digits>`).
#
# Usage:
#   sudo ./scripts/ebpf/attach-l2pw.sh <ac_iface> [ac_iface2 ...]
# Env overrides:
#   NETNS=srv6-lab PIN_ROOT=/sys/fs/bpf/te_l2pw BPF_DIR=/usr/lib/veer
# Pass every AC on each run: one that is left out loses its program, and its frames then go to the
# host stack. Remove its service or take the link down first.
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
SR_DEV="${SR_DEV:-sr0}"
TE_L2_OUTER_DST_MAC="02:56:45:45:52:01"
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
if [[ ! "$PIN_ROOT" =~ ^/sys/fs/bpf/te_l2pw[a-z0-9_-]*$ ]]; then
  echo "ERROR: refusing unsafe PIN_ROOT='${PIN_ROOT}' (must match /sys/fs/bpf/te_l2pw*)" >&2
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

# Gate W3 P2-4: Validate SR_DEV and ALL target AC interfaces BEFORE detaching or mutating pins.
if ! ip -n "$NETNS" link show "$SR_DEV" >/dev/null 2>&1; then
  echo "ERROR: SR redirect device '${SR_DEV}' not found in netns '${NETNS}'" >&2
  exit 1
fi
for dev in "$@"; do
  if ! ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    echo "ERROR: AC interface '${dev}' not found in netns '${NETNS}'" >&2
    exit 1
  fi
done

for tool in bpftool nsenter flock awk sort uniq; do
  command -v "$tool" >/dev/null || { echo "ERROR: missing $tool" >&2; exit 1; }
done
if [[ -n "$(printf '%s\n' "$@" | sort | uniq -d)" ]]; then
  echo "ERROR: an AC is given twice: $*" >&2
  exit 1
fi
# One run at a time per namespace (the hooks) and per pin directory.
exec 9> "/run/veer-l2pw-ns-${NETNS}.lock" 7> "/run/veer-l2pw-pins-${PIN_ROOT##*/}.lock"
{ flock -n 9 && flock -n 7; } || { echo "ERROR: another attach-l2pw.sh is running for $NETNS or $PIN_ROOT" >&2; exit 1; }

# A line reads "ac1(5) tcx/ingress te_l2_pw_encap prog_id 46 ...". bpftool detaches the last program
# of a hook, so a hook that also carries a program of another origin is refused before any change.
shown="$(nsenter --net="/run/netns/${NETNS}" bpftool net show)"
hooked="$(awk '$2 == "tcx/ingress" { sub(/\([0-9]+\)$/, "", $1); print $1, $3 }' <<< "$shown")"
detach=()
while read -r dev; do
  [[ -n "$dev" ]] || continue
  while read -r name; do
    if [[ "$name" != te_l2_pw_encap ]]; then
      echo "ERROR: ${dev} also carries the TCX program '${name}', which is not ours; detach it first" >&2
      exit 1
    fi
    detach+=("$dev")
  done < <(awk -v d="$dev" '$1 == d { print $2 }' <<< "$hooked")
done < <({ awk '$2 == "te_l2_pw_encap" { print $1 }' <<< "$hooked"; printf '%s\n' "$@"; } | sort -u)
if (( ${#detach[@]} > 0 )); then
  mapfile -t detach < <(printf '%s\n' "${detach[@]}" | sort -u)
fi

# Gate W3 P1-1: Ensure SR_DEV carries TE_L2_OUTER_DST_MAC so `bpf_redirect(sr0, BPF_F_INGRESS)`
# passes kernel `eth_type_trans()` as PACKET_HOST instead of dropping as PACKET_OTHERHOST.
ip -n "$NETNS" link set dev "$SR_DEV" address "$TE_L2_OUTER_DST_MAC"

# Gate W3 P2-4: Detach any existing `te_l2_pw_encap` TCX ingress links across ALL links in $NETNS
# so previously attached ACs are never left pinned to an unreferenced stale map.
for dev in "${detach[@]}"; do
  nsenter --net="/run/netns/${NETNS}" bpftool net detach tcx_ingress dev "$dev"
done
rm -rf "${PIN_ROOT}/progs" "${PIN_ROOT}/maps"
mkdir -p "${PIN_ROOT}/progs" "${PIN_ROOT}/maps"

# Load TCX program and pin `te_l2_pw_map` + `te_l2_pw_stats` under ${PIN_ROOT}/maps.
# Memlock is charged to this loader process (`bpftool`), never to `veerd`'s memcg.
bpftool prog loadall "${BPF_DIR}/te_l2_pw.bpf.o" "${PIN_ROOT}/progs" \
  type tc pinmaps "${PIN_ROOT}/maps"

for dev in "$@"; do
  # Disable ingress GRO on each AC (best-effort) because Linux 6.12/7.0 `ipv6_gso_segment()` has
  # no `IPPROTO_ETHERNET` GSO handler and `End.DX2` enforces `skb->len - ETH_HLEN <= odev->mtu`.
  if command -v ethtool >/dev/null 2>&1; then
    nsenter --net="/run/netns/${NETNS}" ethtool -K "$dev" gro off 2>/dev/null || true
  fi
  nsenter --net="/run/netns/${NETNS}" bpftool net attach tcx_ingress \
    pinned "${PIN_ROOT}/progs/te_l2_pw_encap" dev "$dev"
done

echo "te_l2_pw attached in netns=${NETNS} sr_dev=${SR_DEV}(${TE_L2_OUTER_DST_MAC}) pin_root=${PIN_ROOT} acs=($*)"
