#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Loads & attaches TCX eBPF classifier, per-OIF tunnel counters, and optional End.BPF
# strictly inside netns: srv6-lab.
#
# Usage: ./attach-ebpf.sh <wat|sjc|tyo|kix> [bpf_dir]
set -euo pipefail

ROLE="${1:-}"
if [[ -n "${2:-}" ]]; then
  BPF_DIR="$2"
elif [[ -d /usr/local/lib/veer ]]; then
  BPF_DIR="/usr/local/lib/veer"
else
  BPF_DIR="/usr/lib/veer"
fi
NETNS="${NETNS:-srv6-lab}"
PIN_ROOT="/sys/fs/bpf/te_stage3"
FULL_PREFIX_FOR_END="${FULL_PREFIX:-fd7e:7e0f}"
CTL_BIN="${CTL_BIN:-$(command -v veerctl 2>/dev/null || command -v te-ebpf-ctl 2>/dev/null || echo /usr/bin/veerctl)}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel is non-zero; refusing to proceed" >&2
  exit 1
fi

case "$ROLE" in
  wat) NODE_ID=1; TUN_DEVS=(wg-sjc wg-tyo mgre-sjc mgre-tyo) ;;
  sjc) NODE_ID=2; TUN_DEVS=(wg-wat gre-tyo gre-kix mgre-wat) ;;
  tyo) NODE_ID=3; TUN_DEVS=(wg-wat gre-sjc gre-kix mgre-wat) ;;
  kix) NODE_ID=4; TUN_DEVS=(gre-sjc gre-tyo) ;;
  *)
    echo "Usage: $0 <wat|sjc|tyo|kix> [bpf_dir]" >&2
    exit 1
    ;;
esac

if [[ ! -f "${BPF_DIR}/te_tc_classifier.bpf.o" ]]; then
  echo "ERROR: missing ${BPF_DIR}/te_tc_classifier.bpf.o" >&2
  exit 1
fi

# Always cleanly detach previous programs first to avoid duplicate hooks (M11).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
"${SCRIPT_DIR}/teardown-ebpf.sh" "$ROLE" >/dev/null

mkdir -p "${PIN_ROOT}/progs" "${PIN_ROOT}/maps"

# Load both TC programs and pin all maps under /sys/fs/bpf/te_stage3/maps
bpftool prog loadall "${BPF_DIR}/te_tc_classifier.bpf.o" "${PIN_ROOT}/progs" \
  type tc pinmaps "${PIN_ROOT}/maps"

# Use nsenter --net (not ip netns exec) so host /sys/fs/bpf mount remains visible.
nsenter --net="/run/netns/${NETNS}" bpftool net attach tcx_ingress \
  pinned "${PIN_ROOT}/progs/te_tc_classify_eth" dev veth-te

for dev in "${TUN_DEVS[@]}"; do
  if ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    nsenter --net="/run/netns/${NETNS}" bpftool net attach tcx_egress \
      pinned "${PIN_ROOT}/progs/te_tc_oif_counter_l3" dev "$dev"
  fi
done

# Initialize production default rules (no hardcoded test port 5211!).
if [[ ! -x "$CTL_BIN" ]]; then
  echo "ERROR: control binary '$CTL_BIN' not executable (install veerctl / te-ebpf-ctl or set CTL_BIN)." >&2
  exit 1
fi
ctl_args=(--pin-dir "${PIN_ROOT}/maps")
if [[ "$(basename "$CTL_BIN")" == "veerctl" ]]; then
  ctl_args=(ebpf --pin-dir "${PIN_ROOT}/maps")
fi
sid_prefix_args=()
if [[ -n "${USID_PREFIX:-}" || -n "${FULL_PREFIX:-}" || -n "${FLEX_PREFIXES:-}" ]]; then
  if [[ -z "${USID_PREFIX:-}" || -z "${FULL_PREFIX:-}" ]]; then
    echo "ERROR: USID_PREFIX and FULL_PREFIX must be supplied together" >&2
    exit 1
  fi
  sid_prefix_args=(
    --usid-prefix "$USID_PREFIX"
    --full-prefix "$FULL_PREFIX"
  )
  if [[ -n "${FLEX_PREFIXES:-}" ]]; then
    sid_prefix_args+=(--flex-prefixes "$FLEX_PREFIXES")
  fi
else
  echo "WARN: SID prefix map remains fail-closed. Set USID_PREFIX and FULL_PREFIX, optionally FLEX_PREFIXES, or run veerctl ebpf sid-sync before enabling tenant IPv6." >&2
fi
"$CTL_BIN" "${ctl_args[@]}" init-defaults \
  --default-color 20 --ef-color 10 --af11-color 30 \
  --probe-port "${PROBE_PORT:-52010}" --sbfd-port "${SBFD_PORT:-52030}"
if [[ ${#sid_prefix_args[@]} -gt 0 ]]; then
  "$CTL_BIN" "${ctl_args[@]}" sid-sync "${sid_prefix_args[@]}"
fi
if [[ -n "${EXTRA_FLOW_RULE:-}" ]]; then
  # Optional test-only rule, e.g. "0.0.0.0 tcp 5211 20"
  read -r f_dst f_proto f_dport f_color <<< "$EXTRA_FLOW_RULE"
  "$CTL_BIN" "${ctl_args[@]}" flow-set \
    --dst "$f_dst" --proto "$f_proto" --dport "$f_dport" --color "$f_color" --rule-id 10
fi

# Experimental End.BPF SID on SJC (and WAT) loaded via iproute2 (no bpf_skb_pull_data!).
# Pin the EXACT map ID owned by te_end_bpf_prog (never global max(id)).
if [[ ( "$ROLE" == "sjc" || "$ROLE" == "wat" ) && -f "${BPF_DIR}/te_end_bpf.bpf.o" ]]; then
  mkdir -p /sys/fs/bpf/tc/globals
  ip -n "$NETNS" -6 route replace "${FULL_PREFIX_FOR_END}:${NODE_ID}::b0f0" \
    encap seg6local action End.BPF \
    endpoint object "${BPF_DIR}/te_end_bpf.bpf.o" section lwt_seg6local \
    count dev sr0 metric 1024
  rm -f /sys/fs/bpf/tc/globals/end_bpf_stats
  mid="$(python3 - <<'PY'
import json, subprocess
progs = json.loads(subprocess.check_output(["bpftool", "-j", "prog", "show"], text=True))
maps = {m["id"]: m.get("name", "") for m in json.loads(subprocess.check_output(["bpftool", "-j", "map", "show"], text=True))}
cands = []
for p in progs:
    if p.get("name") == "te_end_bpf_prog":
        for mid in p.get("map_ids", []):
            if maps.get(mid) == "end_bpf_stats":
                cands.append((p.get("id", 0), mid))
print(max(cands)[1] if cands else "")
PY
)"
  if [[ -n "$mid" ]]; then
    bpftool map pin id "$mid" /sys/fs/bpf/tc/globals/end_bpf_stats
  fi
fi

echo "eBPF attached on $ROLE (pin_root=${PIN_ROOT})"
