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
tools=(bpftool nsenter flock awk ip)
if [[ ( "$ROLE" == "sjc" || "$ROLE" == "wat" ) && -f "${BPF_DIR}/te_end_bpf.bpf.o" ]]; then
  tools+=(python3) # finds the map of the End.BPF program below
fi
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || { echo "ERROR: missing $tool" >&2; exit 1; }
done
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

pin_id() { # program id of a pin; fails if there is none
  local out
  out="$(bpftool prog show pinned "$1" 2>/dev/null)" || return 1
  [[ "$out" =~ ^([0-9]+): ]] && echo "${BASH_REMATCH[1]}"
}

# Leaves exactly the program pinned at $3 on the hook. The first program on a hook is the one that
# decides, and "net detach" takes the last. Where bpftool has "prepend" and something is attached,
# the hook has a program at every step.
switch_hook() { # switch_hook <ingress|egress> <dev> <pinned program>
  local dir="$1" dev="$2" pin="$3" want out ids=()
  want="$(pin_id "$pin")" || return 1
  out="$(hook_ids "$dir" "$dev")" || return 1
  [[ -z "$out" ]] || mapfile -t ids <<< "$out"
  if (( ${#ids[@]} > 0 )) && [[ "${ids[0]}" != "$want" ]]; then
    # A program can be on a hook only once: take it out of a later place first.
    while [[ " ${ids[*]} " == *" $want "* ]]; do
      netns_bpftool net detach "tcx_${dir}" dev "$dev" || return 1
      unset 'ids[-1]'
    done
    if (( HAVE_PREPEND == 1 )); then
      netns_bpftool net attach "tcx_${dir}" pinned "$pin" dev "$dev" prepend || return 1
      ids=("$want" "${ids[@]}")
    fi
  fi
  if [[ "${ids[0]:-}" == "$want" ]]; then
    while (( ${#ids[@]} > 1 )); do
      netns_bpftool net detach "tcx_${dir}" dev "$dev" || return 1
      unset 'ids[-1]'
    done
  else
    while (( ${#ids[@]} > 0 )); do
      netns_bpftool net detach "tcx_${dir}" dev "$dev" || return 1
      unset 'ids[-1]'
    done
    netns_bpftool net attach "tcx_${dir}" pinned "$pin" dev "$dev" || return 1
  fi
  [[ "$(hook_ids "$dir" "$dev")" == "$want" ]]
}

HAVE_PREPEND=0
net_help="$(bpftool net help 2>&1 || true)" # not a pipe into grep -q: SIGPIPE would read as "no"
if [[ "$net_help" == *prepend* ]]; then HAVE_PREPEND=1; fi

HOOKS=("ingress veth-te te_tc_classify_eth")
for dev in "${TUN_DEVS[@]}"; do
  if ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    HOOKS+=("egress $dev te_tc_oif_counter_l3")
  fi
done

# One run at a time per namespace (the hooks) and per pin directory.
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
  echo "ERROR: veerd or veerctl is updating ${PIN_ROOT}/maps; retry the attach" >&2
  exit 1
}
# Hold that lock while the directory is replaced, so that no write goes to maps on their way out.
lock_maps

# A run that was killed can have left the pins of the running programs under another name (the new
# ones not yet moved into place, or the previous ones moved aside). Give them their name back.
running="$(hook_ids ingress veth-te)"
running="${running%%$'\n'*}"
if [[ -n "$running" && "$(pin_id "${PIN_ROOT}/progs/te_tc_classify_eth" || true)" != "$running" ]]; then
  for d in "$STAGE" "$RETIRED"; do
    if [[ "$(pin_id "${d}/progs/te_tc_classify_eth" || true)" == "$running" ]]; then
      rm -rf "$PIN_ROOT"
      mv "$d" "$PIN_ROOT"
      lock_maps # this is another directory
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
