#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Upgrade of the TC classifier and veerd from the published v0.8.1 binaries, in both orders, with
# real traffic. The configuration has a custom uSID block and a Flex-Algo block, which v0.8.1 does
# not protect, so the test sees which rule is in force:
#   "default"    = the two default SID blocks are dropped (v0.8.1, or a new object not yet synced)
#   "configured" = the blocks of the configuration are dropped
#
#   A. v0.8.1 object, v0.8.1 veerd: default.
#   B. Object first: reattach under the v0.8.1 veerd and veerctl keeps "default" and loses no
#      packet; then the new veerd makes it "configured".
#   C. A v0.8.1 veerctl clears the ready bit: the new veerd repairs it.
#   D. Attach failures (sid-sync, a hook switch, a detach, a missing object, a killed or a second
#      run): the attached programs and the pins stay, no packet is lost, nothing is left behind.
#   E. veerd first: the new veerd on the v0.8.1 object reports degraded; the reattach is picked up.
#   F. Observe mode: reports degraded, writes nothing; after `veerctl ebpf sid-sync` it is clean.
#   G. veerd restarts under traffic: no loss and the prefix map is not rewritten.
#   H. tenant_tunnels: by default a tenant's GRE packet to a host behind this node is dropped; with
#      "drop-local" it is forwarded, one to an address of this node or of a neighbor is dropped, and
#      an address that is added is on the list within a tick. Back to the default, all are dropped.
#   I. teardown-ebpf.sh removes everything. J. The root netns is unchanged.
#
# OLD_DIR holds veerd, veerctl and te_tc_classifier.bpf.o of v0.8.1
# (scripts/ci/fetch-veerd-release.sh v0.8.1 <dir> all).
#
# "A hook is never without a program" (B and D) holds only with a bpftool that has
# "net attach ... prepend". Without it those two checks print SKIP; REQUIRE_PREPEND=1 fails instead.
set -euo pipefail

[[ "${EUID}" -eq 0 ]] || { echo "ERROR: must run as root." >&2; exit 1; }
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VEERD_BIN="${VEERD_BIN:-${REPO_ROOT}/target/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-${REPO_ROOT}/target/ci-fast/veerctl}"
BPF_DIR="${BPF_DIR:-${REPO_ROOT}/ebpf}"
OLD_DIR="${OLD_DIR:-${REPO_ROOT}/target-v081}"
BPFTOOL="${BPFTOOL:-$(command -v bpftool || true)}"
for f in "$VEERD_BIN" "$VEERCTL_BIN" "$OLD_DIR/veerd" "$OLD_DIR/veerctl" "$BPFTOOL"; do
  [[ -x "$f" ]] || { echo "ERROR: missing executable '$f'" >&2; exit 1; }
done
for f in "$BPF_DIR/te_tc_classifier.bpf.o" "$OLD_DIR/te_tc_classifier.bpf.o"; do
  [[ -f "$f" ]] || { echo "ERROR: missing $f" >&2; exit 1; }
done
[[ "$("$OLD_DIR/veerd" --version)" == *0.8.1* ]] || { echo "ERROR: $OLD_DIR/veerd is not v0.8.1" >&2; exit 1; }
mountpoint -q /sys/fs/bpf || { echo "ERROR: /sys/fs/bpf is not mounted" >&2; exit 1; }
HAVE_PREPEND=0
[[ "$("$BPFTOOL" net help 2>&1 || true)" != *prepend* ]] || HAVE_PREPEND=1
if [[ "$HAVE_PREPEND" == 0 && "${REQUIRE_PREPEND:-0}" == 1 ]]; then
  echo "ERROR: ${BPFTOOL} has no 'net attach ... prepend' and REQUIRE_PREPEND=1" >&2
  exit 1
fi
SKIPPED=0

RT="srv6-lab-up-$$"
CLI="srv6-lab-upc-$$"
WORK="$(mktemp -d /tmp/veer-t2-up.XXXXXX)"
export PIN_ROOT="/sys/fs/bpf/te_upg_$$"
MAPS="${PIN_ROOT}/maps"
WORK_PINS="${PIN_ROOT}_extra"
VEERD_PID=""
PING_PID=""
GAP_PID=""
OWN_RT=0
OWN_CLI=0

# The attach script finds bpftool in PATH; the wrapper lets a case fail one chosen call
# (the first that contains FAIL_BPFTOOL).
mkdir "${WORK}/bin"
cat > "${WORK}/bin/bpftool" <<WRAP
#!/usr/bin/env bash
if [[ -n "\${FAIL_BPFTOOL:-}" && "\$*" == *\${FAIL_BPFTOOL}* && ! -e "${WORK}/failed" ]]; then
  touch "${WORK}/failed" # one call only: putting the old programs back must work
  echo "injected failure: bpftool \$*" >&2
  exit 1
fi
if [[ "\${NO_PREPEND:-0}" == 1 && "\$*" == "net help" ]]; then exit 0; fi
exec "$BPFTOOL" "\$@"
WRAP
cat > "${WORK}/bin/ctl-no-sid-sync" <<WRAP
#!/usr/bin/env bash
[[ "\$*" != *sid-sync* ]] || { echo "injected failure: sid-sync" >&2; exit 1; }
exec "$VEERCTL_BIN" ebpf "\$@"
WRAP
chmod +x "${WORK}/bin/"*
export PATH="${WORK}/bin:${PATH}"

stop_veerd() {
  [[ -n "$VEERD_PID" ]] || return 0
  kill "$VEERD_PID" 2>/dev/null || true
  wait "$VEERD_PID" 2>/dev/null || true
  VEERD_PID=""
}
cleanup() {
  stop_veerd
  if [[ -n "$PING_PID" ]]; then kill "$PING_PID" 2>/dev/null || true; fi
  if [[ -n "$GAP_PID" ]]; then kill "$GAP_PID" 2>/dev/null || true; fi
  if [[ "$OWN_RT" == 1 ]]; then ip netns del "$RT" 2>/dev/null || true; fi
  if [[ "$OWN_CLI" == 1 ]]; then ip netns del "$CLI" 2>/dev/null || true; fi
  rm -rf "$PIN_ROOT" "$WORK_PINS" "${PIN_ROOT}_next" "${PIN_ROOT}_prev" "${PIN_ROOT}_old" "$WORK" \
    "/run/veer-ebpf-ns-${RT}.lock" "/run/veer-ebpf-pins-${PIN_ROOT##*/}.lock" || true
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  if [[ -f "${WORK}/veerd.log" ]]; then tail -20 "${WORK}/veerd.log" >&2; fi
  exit 1
}
snapshot_root_netns() {
  { ip -4 route show table all; ip -6 route show table all | sed -E 's/ expires [0-9]+sec//g'
    ip -4 rule show; ip -6 rule show; ip -o link show | awk -F': ' '{print $2}'; } 2>/dev/null | sort > "$1"
}
snapshot_root_netns "${WORK}/root.before"

ip netns add "$RT"; OWN_RT=1
ip netns add "$CLI"; OWN_CLI=1
ip -n "$CLI" link add veth-cli type veth peer name veth-te netns "$RT"
ip -n "$CLI" link set veth-cli up
ip -n "$CLI" link set lo up
ip -n "$RT" link set lo up
ip -n "$RT" link set veth-te up
# veth, not dummy: loading the dummy module creates a dummy0 in the root netns.
ip -n "$RT" link add sr0 type veth peer name sr0-peer
ip -n "$RT" link set sr0-peer up
ip -n "$RT" link set sr0 up
# The one adjacency of the config; its name is one of the tunnels the attach script hooks for "tyo".
ip -n "$RT" link add wg-wat type veth peer name wg-wat-peer
ip -n "$RT" link set wg-wat-peer up
ip -n "$RT" addr add 10.98.13.1/30 dev wg-wat
ip -n "$RT" link set wg-wat up
ip -n "$CLI" addr add 2001:db8:a::2/64 dev veth-cli nodad
ip -n "$RT" addr add 2001:db8:a::1/64 dev veth-te nodad
ip -n "$CLI" -6 route add default via 2001:db8:a::1 proto 199
PLAIN="2001:db8:b::1"
DEF_USID="fd7e:7e00:1::1"
DEF_FULL="fd7e:7e0f:1::1"
CUSTOM="fd00:aa01:1::1"
FLEX="fd00:aa80:1::1"
for a in "$PLAIN" "$DEF_USID" "$DEF_FULL" "$CUSTOM" "$FLEX"; do
  ip -n "$RT" addr add "${a}/128" dev lo nodad
done
ip netns exec "$RT" sysctl -qw net.ipv6.conf.all.forwarding=1

cat > "${WORK}/veerd.toml" <<TOML
execution_mode = "apply"
default_backend = "srv6-usid"
route_proto = 199
sr_dev = "sr0"
usid_prefix = "fd00:aa01"
full_prefix = "fd7e:7e0f"
manage_fwmark_rules = false
manage_locator_routes = false
ebpf_pin_dir = "${MAPS}"

[probe]
node_id = 3
node_name = "tyo"
netns = "${RT}"
probe_port = 52010
metrics_bind = "127.0.0.1:19583"
psk_hex = "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

[[probe.adjacencies]]
peer_id = 1
peer_name = "wat"
iface = "wg-wat"
local_addr = "10.98.13.1"
remote_addr = "10.98.13.2"
configured_mtu = 1420
capacity_mbps = 1000.0
underlay = "ipv4"

[[flex_algos]]
algo = 128
priority = 128
metric = "quantized-baseline-delay"
ula_prefix = "fd00:aa80"
route_proto = 201
table_id = 1601
TOML

start_veerd() { # start_veerd <binary> [args...]
  local bin="$1"
  shift
  "$bin" --config "${WORK}/veerd.toml" "$@" > "${WORK}/veerd.log" 2>&1 &
  VEERD_PID=$!
  for _ in $(seq 60); do
    if metrics >/dev/null; then return 0; fi
    kill -0 "$VEERD_PID" 2>/dev/null || { VEERD_PID=""; fail "veerd exited at start"; }
    sleep 0.1
  done
  fail "veerd did not serve metrics"
}
# veerd serves its API in the netns it was started in.
metrics() {
  python3 -c '
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:19583/metrics", timeout=2).read().decode())' 2>/dev/null
}
degraded() { metrics | awk '$1=="te_ebpf_sid_filter_degraded"{print $2}'; }

# One letter per destination: d = dropped, p = passed.
vector() {
  local a i=0 pids=() out=""
  for a in "$PLAIN" "$DEF_USID" "$DEF_FULL" "$CUSTOM" "$FLEX"; do
    ip netns exec "$CLI" ping -6 -c 1 -W 1 -q "$a" >/dev/null 2>&1 &
    pids+=($!)
  done
  for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then out+=p; else out+=d; fi
  done
  echo "$out"
}
DEFAULT=pddpp
CONFIGURED=ppddd
expect_vector() { # expect_vector <vector> <label>
  local got
  got="$(vector)"
  [[ "$got" == "$1" ]] || fail "$2: plain/default-uSID/default-full/custom/flex = $got, expected $1"
  echo "  $2: $got"
}
wait_for() { # wait_for <seconds> <label> <command...>
  local end=$(( SECONDS + $1 )) label="$2"
  shift 2
  while (( SECONDS <= end )); do
    if "$@"; then return 0; fi
    sleep 0.3
  done
  fail "$label: not reached in time"
}
is_vector() { [[ "$(vector)" == "$1" ]]; }
is_degraded() { [[ "$(degraded)" == "$1" ]]; }

start_ping() {
  ip netns exec "$CLI" ping -6 -i 0.005 -q "$PLAIN" > "${WORK}/ping.out" 2>&1 &
  PING_PID=$!
  sleep 0.3
}
stop_ping() { # stop_ping <label> <most packets that may be lost>
  local sent got
  # ip netns exec runs ping in place, so the PID is ping's own; SIGINT makes it print the summary.
  kill -INT "$PING_PID"
  wait "$PING_PID" 2>/dev/null || true
  PING_PID=""
  read -r sent got < <(awk '/packets transmitted/{print $1, $4}' "${WORK}/ping.out")
  [[ -n "${sent:-}" && "$sent" -gt 20 ]] || fail "$1: no usable ping result"
  # The last request can still be in flight when ping is interrupted.
  (( sent - got <= $2 + 1 )) || fail "$1: lost $(( sent - got )) of $sent packets"
  echo "  $1: $(( sent - got )) of $sent packets missing"
}

# Pings a destination that every rule set of the test drops: a reply means that the request met no
# classifier. Only a bpftool with "prepend" can switch without such a gap.
start_gap() { # start_gap <destination>
  ip netns exec "$CLI" ping -6 -i 0.002 -q "$1" > "${WORK}/gap.out" 2>&1 &
  GAP_PID=$!
  sleep 0.2
}
stop_gap() { # stop_gap <label>
  local sent got
  sleep 0.2
  kill -INT "$GAP_PID"
  wait "$GAP_PID" 2>/dev/null || true
  GAP_PID=""
  read -r sent got < <(awk '/packets transmitted/{print $1, $4}' "${WORK}/gap.out")
  [[ "${sent:-0}" -gt 20 ]] || fail "$1: no usable gap measurement"
  if [[ "$HAVE_PREPEND" == 1 ]]; then
    [[ "$got" == 0 ]] || fail "$1: ${got} of ${sent} packets met no classifier"
  else
    echo "  SKIP [gap] $1: bpftool has no prepend"
    SKIPPED=$((SKIPPED + 1))
  fi
  echo "  $1: ${got} of ${sent} packets met no classifier"
}

attach_new() { # attach_new <veerctl> ; prefixes come from the environment
  rm -f "${WORK}/failed"
  NETNS="$RT" CTL_BIN="$1" bash "${REPO_ROOT}/scripts/ebpf/attach-ebpf.sh" tyo "${OBJ_DIR:-$BPF_DIR}" \
    > "${WORK}/attach.log" 2>&1
}
attached() {
  nsenter --net="/run/netns/${RT}" "$BPFTOOL" -j net show | python3 -c '
import json, sys
for b in json.load(sys.stdin):
    print(" ".join("%s:%s:%s" % (p["devname"], p["kind"], p["prog_id"]) for p in b.get("tc", [])))'
}
# What v0.8.1's attach script does, which is not in the release archive.
attach_old() {
  nsenter --net="/run/netns/${RT}" "$BPFTOOL" net detach tcx_ingress dev veth-te 2>/dev/null || true
  nsenter --net="/run/netns/${RT}" "$BPFTOOL" net detach tcx_egress dev wg-wat 2>/dev/null || true
  rm -rf "$PIN_ROOT"
  mkdir -p "${PIN_ROOT}/progs" "$MAPS"
  "$BPFTOOL" prog loadall "${OLD_DIR}/te_tc_classifier.bpf.o" "${PIN_ROOT}/progs" type tc pinmaps "$MAPS"
  nsenter --net="/run/netns/${RT}" "$BPFTOOL" net attach tcx_ingress pinned "${PIN_ROOT}/progs/te_tc_classify_eth" dev veth-te
  nsenter --net="/run/netns/${RT}" "$BPFTOOL" net attach tcx_egress pinned "${PIN_ROOT}/progs/te_tc_oif_counter_l3" dev wg-wat
  "${OLD_DIR}/veerctl" ebpf --pin-dir "$MAPS" init-defaults --default-color 20 --ef-color 10 \
    --af11-color 30 --probe-port 52010 --sbfd-port 52030 >/dev/null
}
no_leftovers() {
  local d
  for d in next prev old; do
    [[ ! -e "${PIN_ROOT}_${d}" ]] || fail "$1: ${PIN_ROOT}_${d} was left behind"
  done
}

echo "--- 0) A first attach that fails leaves nothing ---"
if FAIL_BPFTOOL="net attach tcx_egress" attach_new "$VEERCTL_BIN"; then fail "first attach with a failing second hook succeeded"; fi
grep -q 'injected failure: bpftool' "${WORK}/attach.log" || { cat "${WORK}/attach.log" >&2; fail "the injected failure was not reached"; }
[[ -z "$(attached | tr -d '[:space:]')" && ! -e "$PIN_ROOT" ]] || fail "a failed first attach left programs or pins"
no_leftovers "failed first attach"

echo "--- A) v0.8.1 object and veerd ---"
attach_old
start_veerd "${OLD_DIR}/veerd"
expect_vector "$DEFAULT" "v0.8.1 throughout"

echo "--- B) Object first, then veerd ---"
start_ping
start_gap "$DEF_FULL"
attach_new "${OLD_DIR}/veerctl" || { cat "${WORK}/attach.log" >&2; fail "attach with the v0.8.1 veerctl"; }
stop_gap "reattach under the v0.8.1 veerd"
stop_ping "reattach under the v0.8.1 veerd" 0
no_leftovers "reattach"
expect_vector "$DEFAULT" "new object, v0.8.1 veerd and veerctl"
stop_veerd
start_veerd "$VEERD_BIN"
expect_vector "$CONFIGURED" "new object, new veerd"
is_degraded 0 || fail "the new veerd reports a degraded filter"

echo "--- C) A v0.8.1 veerctl clears the ready bit ---"
"${OLD_DIR}/veerctl" ebpf --pin-dir "$MAPS" sync-flags >/dev/null
wait_for 12 "repair after a v0.8.1 sync-flags" is_vector "$CONFIGURED"
echo "  repaired by veerd"

echo "--- D) Failed attaches change nothing ---"
before="$(attached)"
[[ "$before" == *veth-te:tcx/ingress:* && "$before" == *wg-wat:tcx/egress:* ]] || fail "both hooks should have a program: '$before'"
ino="$(stat -c %i "$MAPS")"
start_ping
unchanged() { # unchanged <label>
  [[ "$(attached)" == "$before" ]] || { cat "${WORK}/attach.log" >&2; fail "$1: attached programs changed: $(attached), before: $before"; }
  [[ "$(stat -c %i "$MAPS")" == "$ino" ]] || fail "$1: the pins changed"
  no_leftovers "$1"
  if grep -q 'could not all be put back' "${WORK}/attach.log"; then cat "${WORK}/attach.log" >&2; fail "$1: reported that the restore failed"; fi
  echo "  $1: programs and pins kept"
}
if OBJ_DIR=/nonexistent attach_new "$VEERCTL_BIN"; then fail "attach without an object succeeded"; fi
unchanged "missing object"
if USID_PREFIX=fd00:aa01 FULL_PREFIX=fd7e:7e0f attach_new "${WORK}/bin/ctl-no-sid-sync"; then fail "attach with a failing sid-sync succeeded"; fi
grep -q 'injected failure: sid-sync' "${WORK}/attach.log" || fail "the sid-sync failure was not reached"
unchanged "failing sid-sync"
stop_ping "failures before the switch" 0
# The second hook fails after the first was switched: the first goes back to the same program.
if FAIL_BPFTOOL="attach tcx_egress pinned ${PIN_ROOT}_next" attach_new "$VEERCTL_BIN"; then fail "attach with a failing second hook succeeded"; fi
grep -q 'injected failure: bpftool' "${WORK}/attach.log" || fail "the hook failure was not reached"
unchanged "failing second hook"
if NO_PREPEND=1 FAIL_BPFTOOL="attach tcx_egress pinned ${PIN_ROOT}_next" attach_new "$VEERCTL_BIN"; then fail "attach with a failing second hook succeeded"; fi
unchanged "failing second hook, bpftool without prepend"
# The new program is in front of the old one when the detach fails. Putting the old one back must
# not leave the hook empty either.
start_gap "$DEF_FULL"
if FAIL_BPFTOOL="net detach tcx_ingress" attach_new "$VEERCTL_BIN"; then fail "attach with a failing detach succeeded"; fi
stop_gap "failing detach"
unchanged "failing detach"
# A run killed between its two renames: the running programs' pins are still in the staging
# directory, and those of the detached ones were moved aside.
mv "$PIN_ROOT" "${PIN_ROOT}_next"
mkdir -p "${PIN_ROOT}_old/progs" "${PIN_ROOT}_old/maps"
"$BPFTOOL" prog loadall "${OLD_DIR}/te_tc_classifier.bpf.o" "${PIN_ROOT}_old/progs" type tc pinmaps "${PIN_ROOT}_old/maps"
if FAIL_BPFTOOL="prog loadall" attach_new "$VEERCTL_BIN"; then fail "attach with a failing load succeeded"; fi
unchanged "after a run killed before its last rename"
# The same during a restore: the running programs' pins are the ones moved aside.
mv "$PIN_ROOT" "${PIN_ROOT}_old"
if FAIL_BPFTOOL="prog loadall" attach_new "$VEERCTL_BIN"; then fail "attach with a failing load succeeded"; fi
unchanged "after a run killed before its restore"
# Two runs at once: the second is refused.
exec 8> "/run/veer-ebpf-ns-${RT}.lock"
flock 8
if attach_new "$VEERCTL_BIN"; then fail "a second attach ran beside the first"; fi
grep -q 'another attach-ebpf.sh' "${WORK}/attach.log" || { cat "${WORK}/attach.log" >&2; fail "the second run failed for another reason"; }
exec 8>&-
unchanged "second run refused"
expect_vector "$CONFIGURED" "after the failures"
FULL_PREFIX=fd7e:7e0f NO_PREPEND=1 attach_new "$VEERCTL_BIN" || { cat "${WORK}/attach.log" >&2; fail "attach with FULL_PREFIX alone, which v0.8.1 accepts"; }
wait_for 12 "sync after a reattach without prepend" is_vector "$CONFIGURED"
echo "  FULL_PREFIX alone attaches; veerd filled the new map"

echo "--- E) veerd first, then the object ---"
stop_veerd
attach_old
start_veerd "$VEERD_BIN"
expect_vector "$DEFAULT" "v0.8.1 object, new veerd"
is_degraded 1 || fail "the new veerd does not report the missing prefix map"
attach_new "$VEERCTL_BIN" || { cat "${WORK}/attach.log" >&2; fail "attach under the new veerd"; }
wait_for 12 "sync after the reattach" is_vector "$CONFIGURED"
wait_for 12 "degraded cleared" is_degraded 0
echo "  picked up by veerd"

echo "--- F) Observe mode writes nothing ---"
stop_veerd
attach_new "$VEERCTL_BIN" || fail "attach for the observe case"
start_veerd "$VEERD_BIN" --mode observe
sleep 6
expect_vector "$DEFAULT" "observe, map not seeded"
is_degraded 1 || fail "observe mode does not report the unseeded map"
"$VEERCTL_BIN" ebpf --pin-dir "$MAPS" sid-sync --usid-prefix fd00:aa01 --full-prefix fd7e:7e0f \
  --flex-prefixes fd00:aa80 >/dev/null
expect_vector "$CONFIGURED" "observe, seeded by hand"
wait_for 12 "degraded cleared in observe mode" is_degraded 0

echo "--- G) Restarts under traffic ---"
stop_veerd
# Mark the custom block's entry: a rewrite would put the value back to 1.
key=(32 0 0 0 0xfd 0x00 0xaa 0x01 0 0 0 0 0 0 0 0 0 0 0 0)
"$BPFTOOL" map update pinned "${MAPS}/blocked_sid_prefixes" key "${key[@]}" value 7 0 0 0
start_ping
for _ in 1 2 3 4 5; do
  start_veerd "$VEERD_BIN"
  kill -KILL "$VEERD_PID"
  wait "$VEERD_PID" 2>/dev/null || true
  VEERD_PID=""
done
stop_ping "5 kills and restarts" 0
"$BPFTOOL" -j map lookup pinned "${MAPS}/blocked_sid_prefixes" key "${key[@]}" | tr -d ' \n' \
  | grep -q '"value":\["0x07"' || fail "a restart rewrote the prefix map"
expect_vector "$CONFIGURED" "after the restarts"

echo "--- H) Tenant tunnel policy ---"
ip -n "$CLI" addr add 192.0.2.2/24 dev veth-cli
ip -n "$RT" addr add 192.0.2.1/24 dev veth-te
ip -n "$CLI" link set veth-cli address 02:00:00:00:00:0a
ip -n "$RT" link set veth-te address 02:00:00:00:00:0b
# A host behind this node, to which the tenant may run a tunnel of its own.
ip -n "$RT" link add far type veth peer name far-peer netns "$CLI"
ip -n "$CLI" link set far-peer up
ip -n "$RT" link set far up
ip -n "$RT" addr add 203.0.113.1/24 dev far
ip -n "$RT" neigh add 203.0.113.9 lladdr 02:00:00:00:00:0c dev far nud permanent
ip netns exec "$RT" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.veth-te.rp_filter=0
cat > "${WORK}/gre.py" <<'PY'
import socket, struct, sys
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF
h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 4 + 40, 1, 0, 64, 47, 0,
                socket.inet_aton("192.0.2.2"), socket.inet_aton(sys.argv[1]))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("veth-cli", 0))
for _ in range(5):
    s.send(bytes.fromhex("02000000000b02000000000a0800") + h[:10] + struct.pack("!H", csum(h)) + h[12:]
           + struct.pack("!HH", 0, 0x86DD) + b"\x60" + b"\0" * 39)
PY
sec_drops() {
  "$VEERCTL_BIN" ebpf --pin-dir "$MAPS" stats --json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["color_stats"]["security_drops"]["packets"])'
}
far_tx() { ip netns exec "$RT" cat /sys/class/net/far/statistics/tx_packets; }
gre_is() { # gre_is <dropped|passed> <destination>
  local d0
  d0="$(sec_drops)"
  ip netns exec "$CLI" python3 "${WORK}/gre.py" "$2"
  sleep 0.1
  case "$1" in
    dropped) (( $(sec_drops) - d0 == 5 )) ;;
    passed) (( $(sec_drops) - d0 == 0 )) ;;
  esac
}
start_veerd "$VEERD_BIN"
gre_is dropped 203.0.113.9 || fail "the default policy let a tenant tunnel packet through"
stop_veerd
sed -i 's/^\(ebpf_pin_dir.*\)$/\1\ntenant_tunnels = "drop-local"/' "${WORK}/veerd.toml"
start_veerd "$VEERD_BIN"
wait_for 12 "drop-local in force" gre_is passed 203.0.113.9
tx0="$(far_tx)"
gre_is passed 203.0.113.9 || fail "drop-local: a tunnel packet to another host was dropped"
(( $(far_tx) - tx0 >= 5 )) || fail "drop-local: the tunnel packets were not forwarded"
for end in 192.0.2.1 203.0.113.1 10.98.13.1 10.98.13.2 203.0.113.255 127.0.0.1; do
  gre_is dropped "$end" || fail "drop-local: a tunnel packet to ${end} was not dropped"
done
is_degraded 0 || fail "drop-local reports a degraded filter"
ip -n "$RT" addr add 203.0.113.77/32 dev lo
wait_for 12 "an added address on the list" gre_is dropped 203.0.113.77
# A VRF has its own local table.
ip -n "$RT" link add vrf-t type vrf table 1077
ip -n "$RT" link set vrf-t up
ip -n "$RT" link add in-vrf type veth peer name in-vrf-peer
ip -n "$RT" link set in-vrf master vrf-t
ip -n "$RT" link set in-vrf up
ip -n "$RT" addr add 203.0.113.88/32 dev in-vrf
wait_for 12 "an address in a VRF on the list" gre_is dropped 203.0.113.88
expect_vector "$CONFIGURED" "drop-local, SID blocks"
echo "  drop-local: another host reached, own, neighbor, added and VRF addresses dropped"
stop_veerd
gre_is passed 203.0.113.9 || fail "drop-local did not outlive a stop of veerd"
sed -i '/^tenant_tunnels/d' "${WORK}/veerd.toml"
"$VEERD_BIN" --config "${WORK}/veerd.toml" --rollback > "${WORK}/veerd.log" 2>&1 || fail "rollback"
gre_is dropped 203.0.113.9 || fail "a rollback with the setting removed left drop-local in force"
start_veerd "$VEERD_BIN"
wait_for 12 "back to the default" gre_is dropped 203.0.113.9
echo "  back to the default: dropped"
stop_veerd

echo "--- I) Teardown also removes a doubled program ---"
"$BPFTOOL" prog loadall "${BPF_DIR}/te_tc_classifier.bpf.o" "${WORK_PINS}" type tc
nsenter --net="/run/netns/${RT}" "$BPFTOOL" net attach tcx_ingress pinned "${WORK_PINS}/te_tc_classify_eth" dev veth-te
NETNS="$RT" bash "${REPO_ROOT}/scripts/ebpf/teardown-ebpf.sh" tyo > "${WORK}/attach.log" 2>&1 \
  || { cat "${WORK}/attach.log" >&2; fail "teardown"; }
[[ -z "$(attached | tr -d '[:space:]')" && ! -e "$PIN_ROOT" ]] || fail "teardown left programs or pins"

echo "--- J) Root netns unchanged ---"
ip netns del "$RT"; OWN_RT=0
ip netns del "$CLI"; OWN_CLI=0
snapshot_root_netns "${WORK}/root.after"
diff -u "${WORK}/root.before" "${WORK}/root.after" || fail "the root netns changed"
echo "EBPF_UPGRADE_NETNS_ALL_CHECKS_OK (${SKIPPED} skipped)"
