#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Loads & attaches TCX eBPF classifier, per-OIF tunnel counters, and optional End.BPF
# strictly inside netns: srv6-lab.
#
# Usage: ./attach-ebpf.sh <wat|sjc|tyo|kix> [bpf_dir]
#
# A reload is all or nothing: the new object is loaded and configured beside the attached one, then
# each hook is switched over. If any step up to the last switch fails, the programs that were
# attached before are attached again and their pins stay as they were.
# With a bpftool that has "prepend", a hook is never without a program during the switch.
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
PIN_ROOT="${PIN_ROOT:-/sys/fs/bpf/te_stage3}"
STAGE="${PIN_ROOT}_next"   # the new object until it is attached
KEEP="${PIN_ROOT}_prev"    # pins of the programs being replaced, so that they can be put back
RETIRED="${PIN_ROOT}_old"  # the previous pin directory until it is removed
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

if [[ ! "$PIN_ROOT" =~ ^/sys/fs/bpf/te_[a-z0-9_]+$ ]]; then
  echo "ERROR: refusing PIN_ROOT='$PIN_ROOT' (expected /sys/fs/bpf/te_<name>)" >&2
  exit 1
fi
# Everything that can be checked is checked before anything is changed.
if [[ ! -x "$CTL_BIN" ]]; then
  echo "ERROR: control binary '$CTL_BIN' not executable (install veerctl / te-ebpf-ctl or set CTL_BIN)." >&2
  exit 1
fi
sid_prefix_args=()
if [[ -n "${USID_PREFIX:-}" && -n "${FULL_PREFIX:-}" ]]; then
  sid_prefix_args=(--usid-prefix "$USID_PREFIX" --full-prefix "$FULL_PREFIX")
  [[ -z "${FLEX_PREFIXES:-}" ]] || sid_prefix_args+=(--flex-prefixes "$FLEX_PREFIXES")
elif [[ -n "${USID_PREFIX:-}" || -n "${FLEX_PREFIXES:-}" ]]; then
  echo "ERROR: USID_PREFIX and FLEX_PREFIXES can only be given together with both USID_PREFIX and FULL_PREFIX" >&2
  exit 1
else
  echo "NOTE: SID prefixes not given: the classifier drops the default blocks fd7e:7e00::/32 and fd7e:7e0f::/32 until veerd (Apply mode, ebpf_pin_dir set) or veerctl ebpf sid-sync fills the map." >&2
fi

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

# Leaves exactly the program pinned at $3 on the hook.
switch_hook() { # switch_hook <ingress|egress> <dev> <pinned program>
  local dir="$1" dev="$2" pin="$3" ids want left
  ids="$(hook_ids "$dir" "$dev")" || return 1
  want="$(bpftool -j prog show pinned "$pin" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || return 1
  [[ "$ids" != "$want" ]] || return 0
  left="$(wc -w <<< "$ids")"
  # A program can be on a hook only once, so one that is already there cannot be put in front.
  if (( left > 0 && HAVE_PREPEND == 1 )) && ! grep -qx "$want" <<< "$ids"; then
    # The new program runs first and its verdict ends the chain; then the old ones go, last first.
    netns_bpftool net attach "tcx_${dir}" pinned "$pin" dev "$dev" prepend || return 1
    while (( left-- > 0 )); do netns_bpftool net detach "tcx_${dir}" dev "$dev" || return 1; done
  else
    while (( left-- > 0 )); do netns_bpftool net detach "tcx_${dir}" dev "$dev" || return 1; done
    netns_bpftool net attach "tcx_${dir}" pinned "$pin" dev "$dev" || return 1
  fi
  ids="$(hook_ids "$dir" "$dev")" || return 1
  [[ "$ids" == "$want" ]]
}

HAVE_PREPEND=0
if bpftool net help 2>&1 | grep -q prepend; then HAVE_PREPEND=1; fi

HOOKS=("ingress veth-te te_tc_classify_eth")
for dev in "${TUN_DEVS[@]}"; do
  if ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    HOOKS+=("egress $dev te_tc_oif_counter_l3")
  fi
done

# One run at a time per namespace (the hooks) and per pin directory.
exec 9> "/run/veer-ebpf-ns-${NETNS}.lock" 7> "/run/veer-ebpf-pins-${PIN_ROOT##*/}.lock"
{ flock -n 9 && flock -n 7; } || { echo "ERROR: another attach-ebpf.sh or teardown-ebpf.sh is running for $NETNS or $PIN_ROOT" >&2; exit 1; }

# A run that was killed can have left the pins of the running programs under another name (the new
# ones not yet moved into place, or the previous ones moved aside). Give them their name back.
pin_id() { bpftool -j prog show pinned "$1" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null; }
running="$(hook_ids ingress veth-te)"
running="${running%%$'\n'*}"
if [[ -n "$running" && "$(pin_id "${PIN_ROOT}/progs/te_tc_classify_eth")" != "$running" ]]; then
  for d in "$STAGE" "$RETIRED"; do
    if [[ "$(pin_id "${d}/progs/te_tc_classify_eth")" == "$running" ]]; then
      rm -rf "$PIN_ROOT"
      mv "$d" "$PIN_ROOT"
      break
    fi
  done
fi
rm -rf "$STAGE" "$KEEP" "$RETIRED"

SWITCHED=0
COMMITTED=0
restore() {
  local rc=$? n dir dev id ids put_back=1
  trap - EXIT
  set +e # every step is tried
  if (( COMMITTED == 1 )); then
    if (( rc != 0 )); then
      echo "ERROR: the TC classifier is attached on $ROLE, but the End.BPF step after it failed" >&2
    fi
    rm -rf "$KEEP" "$RETIRED"
    exit "$rc"
  fi
  (( rc != 0 )) || rc=1
  if [[ ! -e "$PIN_ROOT" && -e "$RETIRED" ]]; then mv "$RETIRED" "$PIN_ROOT" || put_back=0; fi
  for (( n = 0; n < SWITCHED; n++ )); do
    read -r dir dev _ <<< "${HOOKS[$n]}"
    if [[ -e "${KEEP}/${n}" ]]; then
      switch_hook "$dir" "$dev" "${KEEP}/${n}" || put_back=0
    else
      # Nothing was attached there before.
      ids="$(hook_ids "$dir" "$dev")" || put_back=0
      for id in $ids; do
        netns_bpftool net detach "tcx_${dir}" dev "$dev" || put_back=0
      done
    fi
  done
  if (( put_back == 1 )); then
    rm -rf "$STAGE" "$KEEP"
    echo "ERROR: attach failed on $ROLE; the previous eBPF programs and pins are in place" >&2
  else
    echo "ERROR: attach failed on $ROLE and the previous programs could not all be put back." >&2
    echo "ERROR: check 'bpftool net show' in $NETNS; pins kept in $STAGE, $KEEP and, if it exists, $RETIRED. Re-run this script, or teardown-ebpf.sh first." >&2
  fi
  exit "$rc"
}
trap restore EXIT

# 1) Load and configure the new object beside the old one.
mkdir -p "${STAGE}/progs" "${STAGE}/maps"
bpftool prog loadall "${BPF_DIR}/te_tc_classifier.bpf.o" "${STAGE}/progs" \
  type tc pinmaps "${STAGE}/maps"
ctl_args=(--pin-dir "${STAGE}/maps")
if [[ "$(basename "$CTL_BIN")" == "veerctl" ]]; then
  ctl_args=(ebpf --pin-dir "${STAGE}/maps")
fi
# Production default rules (no hardcoded test port 5211!).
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

# 2) Keep the attached programs alive. Only the first of our programs on a hook ever runs: its
#    verdict ends the chain. Others are leftovers and are not put back.
mkdir "$KEEP"
for n in "${!HOOKS[@]}"; do
  read -r dir dev _ <<< "${HOOKS[$n]}"
  ids="$(hook_ids "$dir" "$dev")"
  id="${ids%%$'\n'*}"
  [[ -z "$id" ]] || bpftool prog pin id "$id" "${KEEP}/${n}"
done

# 3) Switch hook by hook, then move the pins into place.
trap '' HUP INT TERM
for hook in "${HOOKS[@]}"; do
  read -r dir dev prog <<< "$hook"
  SWITCHED=$(( SWITCHED + 1 ))
  switch_hook "$dir" "$dev" "${STAGE}/progs/${prog}"
done
if [[ -e "$PIN_ROOT" ]]; then mv "$PIN_ROOT" "$RETIRED"; fi
mv "$STAGE" "$PIN_ROOT"
COMMITTED=1
trap - HUP INT TERM
rm -rf "$RETIRED"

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
