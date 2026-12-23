#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Reproducible single-host 6-netns A/B benchmark harness:
#   Compares `static`, `veer`, `babel-rtt-default`, and `babel-rtt-matched` across
#   the pre-registered F0..F10 fault matrix in eval/ab/matrix.toml.
#
# Topology (6 isolated namespaces, zero host netns contamination):
#   HA (10.99.1.2/24) <-> A (node 1) --- 20 ms --- B (node 2) <-> HB (10.99.2.2/24)
#                         |  \                   /  |
#                         |   15 ms -- C -- 15 ms   |  (primary relay: 30 ms)
#                         +--- 18 ms -- D -- 18 ms -+  (secondary relay: 36 ms)
#
# Usage:
#   sudo ./bench/ab/run.sh --smoke --out /tmp/veer-ab-smoke
#   sudo ./bench/ab/run.sh --cells F0,F1,F2,F3,F4,F5,F6,F7,F8,F9,F10 --repeats 5 --out ./ab-results
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VEERD_BIN="${VEERD_BIN:-}"
VEERCTL_BIN="${VEERCTL_BIN:-}"
AB_PROBE_BIN="${AB_PROBE_BIN:-}"

find_bin() {
  local name="$1"
  local explicit="$2"
  for cand in \
    "$explicit" \
    "${REPO_ROOT}/target/ci-fast/${name}" \
    "${REPO_ROOT}/target/release/${name}" \
    "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/${name}" \
    "$(command -v "$name" 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      # Absolute: a bare name would pass -x as ./name but execute from PATH.
      realpath -- "$cand"
      return 0
    fi
  done
  return 1
}

SMOKE=0
OUT_DIR=""
SYSTEMS_CSV=""
CELLS_CSV=""
REPEATS=""
SEED=20261220
PROBE_PPS=50
WARMUP_S=12
FAULT_S=30
RECOVERY_S=15
GIT_COMMIT="${BENCH_GIT_COMMIT:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke) SMOKE=1; shift ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --systems) SYSTEMS_CSV="$2"; shift 2 ;;
    --cells) CELLS_CSV="$2"; shift 2 ;;
    --repeats) REPEATS="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --pps) PROBE_PPS="$2"; shift 2 ;;
    --git-commit) GIT_COMMIT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: sudo ./bench/ab/run.sh [--smoke] [--out <dir>] [--systems static,veer,babel-rtt-default,babel-rtt-matched] [--cells F0,F1,...] [--repeats N] [--seed N] [--git-commit <40 hex>]"
      exit 0
      ;;
    *) echo "ERROR: unknown arg '$1'" >&2; exit 1 ;;
  esac
done

if [[ "$SMOKE" -eq 1 ]]; then
  CELLS_CSV="${CELLS_CSV:-F0,F1}"
  REPEATS="${REPEATS:-1}"
  WARMUP_S=5
  FAULT_S=10
  RECOVERY_S=3
  PROBE_PPS=40
  if [[ -z "$SYSTEMS_CSV" ]]; then
    if command -v babeld >/dev/null 2>&1; then
      SYSTEMS_CSV="static,veer,babel-rtt-default"
    else
      SYSTEMS_CSV="static,veer"
    fi
  fi
else
  CELLS_CSV="${CELLS_CSV:-F0,F1,F2,F3,F4,F5,F6,F7,F8,F9,F10}"
  REPEATS="${REPEATS:-5}"
  if [[ -z "$SYSTEMS_CSV" ]]; then
    if command -v babeld >/dev/null 2>&1; then
      SYSTEMS_CSV="static,veer,babel-rtt-default,babel-rtt-matched"
    else
      echo "WARN: babeld not installed; running static,veer only (install babeld for full 4-profile A/B)." >&2
      SYSTEMS_CSV="static,veer"
    fi
  fi
fi

OUT_DIR="${OUT_DIR:-/tmp/veer-ab-$(date -u +%Y%m%dT%H%M%SZ)}"
# The analyzer aggregates every trial directory, so old ones would inherit the new manifest.
if [[ -e "${OUT_DIR}/trials" ]]; then
  echo "ERROR: ${OUT_DIR}/trials already exists; use a fresh --out directory" >&2
  exit 1
fi
mkdir -p "${OUT_DIR}/trials"

VEERD_BIN="$(find_bin veerd "$VEERD_BIN")" || { echo "ERROR: veerd binary not found" >&2; exit 1; }
VEERCTL_BIN="$(find_bin veerctl "$VEERCTL_BIN")" || { echo "ERROR: veerctl binary not found" >&2; exit 1; }
AB_PROBE_BIN="$(find_bin veer-ab-probe "$AB_PROBE_BIN")" || { echo "ERROR: veer-ab-probe binary not found (build -p veer-ab-probe)" >&2; exit 1; }

for tool in ip tc nft curl python3 ping sysctl sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: missing required command '$tool'" >&2; exit 1; }
done

NS_A="srv6-lab-ab-a"
NS_B="srv6-lab-ab-b"
NS_C="srv6-lab-ab-c"
NS_D="srv6-lab-ab-d"
NS_HA="srv6-lab-ab-ha"
NS_HB="srv6-lab-ab-hb"
ALL_NSS=("$NS_A" "$NS_B" "$NS_C" "$NS_D" "$NS_HA" "$NS_HB")

WORK_DIR="$(mktemp -d /tmp/veer-ab-work.XXXXXX)"
chmod 700 "$WORK_DIR"
DAEMON_PIDS=()
BG_PIDS=()

stop_pids() {
  local p
  for p in "$@"; do
    if [[ -n "$p" ]]; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
}

cleanup() {
  set +e
  stop_pids "${BG_PIDS[@]:-}"
  stop_pids "${DAEMON_PIDS[@]:-}"
  for ns in "${ALL_NSS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

# Identify every input before touching the network.
PROVENANCE_BINARIES=(--binary "veerd=${VEERD_BIN}" --binary "veerctl=${VEERCTL_BIN}" --binary "veer_ab_probe=${AB_PROBE_BIN}")
if [[ ",${SYSTEMS_CSV}" == *",babel"* ]]; then
  BABELD_BIN="$(command -v babeld)" || { echo "ERROR: --systems selects babel but babeld is not installed" >&2; exit 1; }
  PROVENANCE_BINARIES+=(--binary "babeld=${BABELD_BIN}")
fi
python3 "${REPO_ROOT}/bench/manifest.py" capture --repo-root "$REPO_ROOT" --git-commit "$GIT_COMMIT" \
  --systems "$SYSTEMS_CSV" "${PROVENANCE_BINARIES[@]}" --out "${WORK_DIR}/provenance.json"

# Pre-run environment diagnostics & manifest capture.
modprobe vrf 2>/dev/null || true
modprobe sch_netem 2>/dev/null || true
modprobe sch_tbf 2>/dev/null || true

set +e
"$VEERCTL_BIN" doctor --json > "${OUT_DIR}/doctor.json"
DOCTOR_RC=$?
set -e

# Build 6 isolated network namespaces.
for ns in "${ALL_NSS[@]}"; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -q -w \
    net.ipv4.ip_forward=1 \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.keep_addr_on_down=1 \
    net.ipv6.conf.default.keep_addr_on_down=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0
done

# Configure SRv6 + VRF scaffolding on routers A, B, C, D.
ROUTER_NSS=("$NS_A" "$NS_B" "$NS_C" "$NS_D")
for idx in 0 1 2 3; do
  ns="${ROUTER_NSS[$idx]}"
  nid=$((idx + 1))
  ip netns exec "$ns" sysctl -q -w \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.vrf.strict_mode=1
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010
  ip -n "$ns" link set vrf-c10 up
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1010
  ip -n "$ns" -6 route replace "fd7e:7e00:${nid}::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n "$ns" addr add "fd7e:7e00:${nid}::1/128" dev sr0
  ip -n "$ns" sr tunsrc set "fd7e:7e00:${nid}::1"
  ip -n "$ns" -6 route replace "fd7e:7e00:${nid}:d010::/64" encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
done

disable_offloads() {
  local ns="$1" dev="$2"
  if command -v ethtool >/dev/null 2>&1; then
    ip netns exec "$ns" ethtool -K "$dev" tso off gso off gro off >/dev/null 2>&1 || true
  fi
}

add_link() {
  local ns1="$1" dev1="$2" ip1="$3" ip6_1="$4"
  local ns2="$5" dev2="$6" ip2="$7" ip6_2="$8"
  local dms="$9"
  ip -n "$ns1" link add "$dev1" mtu 1500 type veth peer name "$dev2" mtu 1500 netns "$ns2"
  ip -n "$ns1" addr add "$ip1" dev "$dev1"
  ip -n "$ns2" addr add "$ip2" dev "$dev2"
  if [[ -n "$ip6_1" ]]; then
    ip -n "$ns1" -6 addr add "$ip6_1" nodad dev "$dev1"
    ip -n "$ns2" -6 addr add "$ip6_2" nodad dev "$dev2"
  fi
  ip -n "$ns1" link set "$dev1" up
  ip -n "$ns2" link set "$dev2" up
  disable_offloads "$ns1" "$dev1"
  disable_offloads "$ns2" "$dev2"
  if [[ "$dms" -gt 0 ]]; then
    tc -n "$ns1" qdisc replace dev "$dev1" root netem delay "${dms}ms"
    tc -n "$ns2" qdisc replace dev "$dev2" root netem delay "${dms}ms"
  fi
}

# Edge hosts HA <-> A and HB <-> B (0 ms access links, so HA/HB traffic transits A & B cleanly).
add_link "$NS_HA" ha0 10.99.1.2/24 "" "$NS_A" a-ha 10.99.1.1/24 "" 0
add_link "$NS_HB" hb0 10.99.2.2/24 "" "$NS_B" b-hb 10.99.2.1/24 "" 0
ip -n "$NS_HA" route replace default via 10.99.1.1 dev ha0
ip -n "$NS_HB" route replace default via 10.99.2.1 dev hb0

# Core underlay veth links
add_link "$NS_A" v-ab 10.98.12.1/30 fd7e:98:12::1/64 "$NS_B" v-ba 10.98.12.2/30 fd7e:98:12::2/64 20
add_link "$NS_A" v-ac 10.98.13.1/30 fd7e:98:13::1/64 "$NS_C" v-ca 10.98.13.2/30 fd7e:98:13::2/64 15
add_link "$NS_C" v-cb 10.98.23.1/30 fd7e:98:23::1/64 "$NS_B" v-bc 10.98.23.2/30 fd7e:98:23::2/64 15
add_link "$NS_A" v-ad 10.98.14.1/30 fd7e:98:14::1/64 "$NS_D" v-da 10.98.14.2/30 fd7e:98:14::2/64 18
add_link "$NS_D" v-db 10.98.24.1/30 fd7e:98:24::1/64 "$NS_B" v-bd 10.98.24.2/30 fd7e:98:24::2/64 18

restore_baseline_links() {
  ip -n "$NS_A" link set v-ab up 2>/dev/null || true
  ip -n "$NS_B" link set v-ba up 2>/dev/null || true
  ip -n "$NS_A" -6 addr replace fd7e:98:12::1/64 nodad dev v-ab 2>/dev/null || true
  ip -n "$NS_B" -6 addr replace fd7e:98:12::2/64 nodad dev v-ba 2>/dev/null || true
  ip netns exec "$NS_B" nft delete table inet ab_fault 2>/dev/null || true
  ip netns exec "$NS_A" nft delete table inet ab_fault 2>/dev/null || true
  # Delete root qdisc on v-ab/v-ba first so any child tbf (handle 10: from F6) is removed completely.
  tc -n "$NS_A" qdisc del dev v-ab root 2>/dev/null || true
  tc -n "$NS_B" qdisc del dev v-ba root 2>/dev/null || true
  tc -n "$NS_A" qdisc replace dev v-ab root netem delay 20ms
  tc -n "$NS_B" qdisc replace dev v-ba root netem delay 20ms
  tc -n "$NS_A" qdisc replace dev v-ac root netem delay 15ms
  tc -n "$NS_C" qdisc replace dev v-ca root netem delay 15ms
  tc -n "$NS_C" qdisc replace dev v-cb root netem delay 15ms
  tc -n "$NS_B" qdisc replace dev v-bc root netem delay 15ms
  tc -n "$NS_A" qdisc replace dev v-ad root netem delay 18ms
  tc -n "$NS_D" qdisc replace dev v-da root netem delay 18ms
  tc -n "$NS_D" qdisc replace dev v-db root netem delay 18ms
  tc -n "$NS_B" qdisc replace dev v-bd root netem delay 18ms
  # Ensure SRv6 seg6_enabled + static /48 locators are installed on all core links.
  for pair in \
    "$NS_A:v-ab" "$NS_A:v-ac" "$NS_A:v-ad" \
    "$NS_B:v-ba" "$NS_B:v-bc" "$NS_B:v-bd" \
    "$NS_C:v-ca" "$NS_C:v-cb" \
    "$NS_D:v-da" "$NS_D:v-db"; do
    ip netns exec "${pair%:*}" sysctl -q -w "net.ipv6.conf.${pair#*:}.seg6_enabled=1"
  done
  ip -n "$NS_A" -6 route replace fd7e:7e00:2::/48 proto 4 via fd7e:98:12::2 dev v-ab
  ip -n "$NS_A" -6 route replace fd7e:7e00:3::/48 proto 4 via fd7e:98:13::2 dev v-ac
  ip -n "$NS_A" -6 route replace fd7e:7e00:4::/48 proto 4 via fd7e:98:14::2 dev v-ad
  ip -n "$NS_B" -6 route replace fd7e:7e00:1::/48 proto 4 via fd7e:98:12::1 dev v-ba
  ip -n "$NS_B" -6 route replace fd7e:7e00:3::/48 proto 4 via fd7e:98:23::1 dev v-bc
  ip -n "$NS_B" -6 route replace fd7e:7e00:4::/48 proto 4 via fd7e:98:24::1 dev v-bd
  ip -n "$NS_C" -6 route replace fd7e:7e00:1::/48 proto 4 via fd7e:98:13::1 dev v-ca
  ip -n "$NS_C" -6 route replace fd7e:7e00:2::/48 proto 4 via fd7e:98:23::2 dev v-cb
  ip -n "$NS_D" -6 route replace fd7e:7e00:1::/48 proto 4 via fd7e:98:14::1 dev v-da
  ip -n "$NS_D" -6 route replace fd7e:7e00:2::/48 proto 4 via fd7e:98:24::2 dev v-db
}
restore_baseline_links

# Generate veer configs once in WORK_DIR (ephemeral PSK).
PSK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
write_veer_configs() {
  cat > "${WORK_DIR}/veer-a.toml" <<EOF
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010
hysteresis_abs_ms = 3.5
hysteresis_rtt_pct = 0.08
confirm_ticks = 2
min_hold_s = 5
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 1
node_name = "ab-a"
netns = "${NS_A}"
probe_port = 52010
metrics_bind = "127.0.0.1:19481"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 2
peer_name = "ab-b"
iface = "v-ab"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "ab-c"
iface = "v-ac"
local_addr = "10.98.13.1"
remote_addr = "10.98.13.2"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 4
peer_name = "ab-d"
iface = "v-ad"
local_addr = "10.98.14.1"
remote_addr = "10.98.14.2"
configured_mtu = 1500
capacity_mbps = 1000.0

[[policies]]
name = "ab-a-to-b"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.99.2.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF

  cat > "${WORK_DIR}/veer-b.toml" <<EOF
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010
hysteresis_abs_ms = 3.5
hysteresis_rtt_pct = 0.08
confirm_ticks = 2
min_hold_s = 5
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 2
node_name = "ab-b"
netns = "${NS_B}"
probe_port = 52010
metrics_bind = "127.0.0.1:19482"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "ab-a"
iface = "v-ba"
local_addr = "10.98.12.2"
remote_addr = "10.98.12.1"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "ab-c"
iface = "v-bc"
local_addr = "10.98.23.2"
remote_addr = "10.98.23.1"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 4
peer_name = "ab-d"
iface = "v-bd"
local_addr = "10.98.24.2"
remote_addr = "10.98.24.1"
configured_mtu = 1500
capacity_mbps = 1000.0

[[policies]]
name = "ab-b-to-a"
endpoint = 1
color = 10
objective = "min-latency"
dst_prefix = "10.99.1.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF

  cat > "${WORK_DIR}/veer-c.toml" <<EOF
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 3
node_name = "ab-c"
netns = "${NS_C}"
probe_port = 52010
metrics_bind = "127.0.0.1:19483"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "ab-a"
iface = "v-ca"
local_addr = "10.98.13.2"
remote_addr = "10.98.13.1"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 2
peer_name = "ab-b"
iface = "v-cb"
local_addr = "10.98.23.1"
remote_addr = "10.98.23.2"
configured_mtu = 1500
capacity_mbps = 1000.0
EOF

  cat > "${WORK_DIR}/veer-d.toml" <<EOF
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 4
node_name = "ab-d"
netns = "${NS_D}"
probe_port = 52010
metrics_bind = "127.0.0.1:19484"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "ab-a"
iface = "v-da"
local_addr = "10.98.14.2"
remote_addr = "10.98.14.1"
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 2
peer_name = "ab-b"
iface = "v-db"
local_addr = "10.98.24.1"
remote_addr = "10.98.24.2"
configured_mtu = 1500
capacity_mbps = 1000.0
EOF
  chmod 600 "${WORK_DIR}"/veer-*.toml
}
write_veer_configs

teardown_system() {
  stop_pids "${DAEMON_PIDS[@]:-}"
  DAEMON_PIDS=()
  rm -f "${WORK_DIR}"/babel-*.pid 2>/dev/null || true
  for n in a b c d; do
    "$VEERD_BIN" --config "${WORK_DIR}/veer-${n}.toml" --rollback >/dev/null 2>&1 || true
  done
  for ns in "$NS_A" "$NS_B" "$NS_C" "$NS_D"; do
    ip -n "$ns" route flush proto 42 2>/dev/null || true
  done
  # Only remove remote/static overlay routes; never delete a router's own connected access subnet!
  ip -n "$NS_A" route del 10.99.2.0/24 2>/dev/null || true
  ip -n "$NS_A" route del 10.99.1.0/24 proto 4 2>/dev/null || true
  ip -n "$NS_B" route del 10.99.1.0/24 2>/dev/null || true
  ip -n "$NS_B" route del 10.99.2.0/24 proto 4 2>/dev/null || true
  # Restore edge access ports out of VRF and re-add addresses cleanly so kernel recreates connected routes.
  ip -n "$NS_A" link set a-ha nomaster 2>/dev/null || true
  ip -n "$NS_B" link set b-hb nomaster 2>/dev/null || true
  ip -n "$NS_A" addr flush dev a-ha 2>/dev/null || true
  ip -n "$NS_B" addr flush dev b-hb 2>/dev/null || true
  ip -n "$NS_A" addr add 10.99.1.1/24 dev a-ha
  ip -n "$NS_B" addr add 10.99.2.1/24 dev b-hb
  ip -n "$NS_A" link set a-ha up
  ip -n "$NS_B" link set b-hb up
}

start_system() {
  local sys="$1"
  teardown_system
  restore_baseline_links

  case "$sys" in
    static)
      ip -n "$NS_A" route replace 10.99.2.0/24 via 10.98.12.2 dev v-ab
      ip -n "$NS_B" route replace 10.99.1.0/24 via 10.98.12.1 dev v-ba
      ;;
    veer)
      ip -n "$NS_A" link set a-ha master vrf-c10 up
      ip -n "$NS_B" link set b-hb master vrf-c10 up
      ip -n "$NS_A" addr replace 10.99.1.1/24 dev a-ha
      ip -n "$NS_B" addr replace 10.99.2.1/24 dev b-hb
      for n in a b c d; do
        "$VEERD_BIN" --config "${WORK_DIR}/veer-${n}.toml" >"${WORK_DIR}/veer-${n}.log" 2>&1 &
        DAEMON_PIDS+=($!)
      done
      for _ in $(seq 1 30); do
        if python3 - <<'PY'
import json, urllib.request
try:
    pa = json.loads(urllib.request.urlopen("http://127.0.0.1:19481/v1/paths", timeout=1).read())
    pb = json.loads(urllib.request.urlopen("http://127.0.0.1:19482/v1/paths", timeout=1).read())
    if pa and pb and pa[0]["active_hops"] == [1, 2] and pb[0]["active_hops"] == [2, 1]:
        raise SystemExit(0)
except Exception:
    pass
raise SystemExit(1)
PY
        then
          break
        fi
        sleep 0.5
      done
      ;;
    babel-rtt-default|babel-rtt-matched)
      local hi="4" pen="96" decay="42"
      if [[ "$sys" == "babel-rtt-matched" ]]; then
        hi="0.5"; pen="200"; decay="64"
      fi
      # Install explicit proto 4 (RTPROT_STATIC) overlay routes for babeld redistribution
      # (upstream babeld filters out RTPROT_KERNEL connected routes before redistribute rules).
      ip -n "$NS_A" route add 10.99.1.0/24 dev a-ha proto 4 metric 50
      ip -n "$NS_B" route add 10.99.2.0/24 dev b-hb proto 4 metric 50
      cat > "${WORK_DIR}/babel-a.conf" <<EOF
default enable-timestamps true rtt-min 10 rtt-max 120 max-rtt-penalty ${pen} rtt-decay ${decay} hello-interval ${hi}
redistribute ip 10.99.1.0/24 eq 24 proto 4 allow
redistribute local deny
EOF
      cat > "${WORK_DIR}/babel-b.conf" <<EOF
default enable-timestamps true rtt-min 10 rtt-max 120 max-rtt-penalty ${pen} rtt-decay ${decay} hello-interval ${hi}
redistribute ip 10.99.2.0/24 eq 24 proto 4 allow
redistribute local deny
EOF
      cat > "${WORK_DIR}/babel-c.conf" <<EOF
default enable-timestamps true rtt-min 10 rtt-max 120 max-rtt-penalty ${pen} rtt-decay ${decay} hello-interval ${hi}
redistribute local deny
EOF
      cp "${WORK_DIR}/babel-c.conf" "${WORK_DIR}/babel-d.conf"
      ip netns exec "$NS_A" babeld -c "${WORK_DIR}/babel-a.conf" -I "${WORK_DIR}/babel-a.pid" -S "${WORK_DIR}/babel-a.state" v-ab v-ac v-ad >"${WORK_DIR}/babel-a.log" 2>&1 &
      DAEMON_PIDS+=($!)
      ip netns exec "$NS_B" babeld -c "${WORK_DIR}/babel-b.conf" -I "${WORK_DIR}/babel-b.pid" -S "${WORK_DIR}/babel-b.state" v-ba v-bc v-bd >"${WORK_DIR}/babel-b.log" 2>&1 &
      DAEMON_PIDS+=($!)
      ip netns exec "$NS_C" babeld -c "${WORK_DIR}/babel-c.conf" -I "${WORK_DIR}/babel-c.pid" -S "${WORK_DIR}/babel-c.state" v-ca v-cb >"${WORK_DIR}/babel-c.log" 2>&1 &
      DAEMON_PIDS+=($!)
      ip netns exec "$NS_D" babeld -c "${WORK_DIR}/babel-d.conf" -I "${WORK_DIR}/babel-d.pid" -S "${WORK_DIR}/babel-d.state" v-da v-db >"${WORK_DIR}/babel-d.log" 2>&1 &
      DAEMON_PIDS+=($!)
      for _ in $(seq 1 40); do
        if ip netns exec "$NS_HA" ping -c 1 -W 1 10.99.2.2 >/dev/null 2>&1; then
          break
        fi
        sleep 0.5
      done
      ;;
    *) echo "ERROR: unknown system '$sys'" >&2; exit 1 ;;
  esac
  # Warm ARP and verify end-to-end baseline reachability HA <-> HB before recording trial!
  if ! ip netns exec "$NS_HA" ping -c 2 -i 0.1 -W 1 10.99.2.2 >/dev/null 2>&1; then
    echo "ERROR: baseline HA->HB ping failed for system=${sys}" >&2
    ip -n "$NS_A" route show table all >&2 || true
    ip -n "$NS_B" route show table all >&2 || true
    cat "${WORK_DIR}/babel-a.log" >&2 2>/dev/null || true
    exit 1
  fi
}

cell_meta() {
  case "$1" in
    F0)  echo "baseline_healthy|none|20.0|20.0" ;;
    F1)  echo "asym_delay_ba_80ms|ba|20.0|30.0" ;;
    F2)  echo "asym_delay_ab_80ms_mirror|ab|30.0|20.0" ;;
    F3)  echo "sym_delay_both_40ms_tie|both|30.0|30.0" ;;
    F4)  echo "asym_loss_ba_3pct_and_10pct|ba|20.0|30.0" ;;
    F5)  echo "asym_jitter_ba|ba|20.0|30.0" ;;
    F6)  echo "bidir_tbf_congestion|both|30.0|30.0" ;;
    F7)  echo "hard_link_down_recovery|both|30.0|30.0" ;;
    F8)  echo "square_wave_hysteresis|ba|20.0|30.0" ;;
    F9)  echo "relay_c_degradation_secondary_d|ba|20.0|36.0" ;;
    F10) echo "unidir_grey_blackhole_ba|ba|20.0|30.0" ;;
    *) echo "ERROR: unknown cell '$1'" >&2; exit 1 ;;
  esac
}

run_fault_window() {
  local cell="$1"
  local dur="$2"
  case "$cell" in
    F0)
      sleep "$dur"
      ;;
    F1)
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 100ms
      sleep "$dur"
      ;;
    F2)
      tc -n "$NS_A" qdisc change dev v-ab root netem delay 100ms
      sleep "$dur"
      ;;
    F3)
      tc -n "$NS_A" qdisc change dev v-ab root netem delay 60ms
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 60ms
      sleep "$dur"
      ;;
    F4)
      local half=$((dur / 2))
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 20ms loss 3%
      sleep "$half"
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 20ms loss 10%
      sleep $((dur - half))
      ;;
    F5)
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 55ms 25ms distribution normal
      sleep "$dur"
      ;;
    F6)
      tc -n "$NS_A" qdisc del dev v-ab root 2>/dev/null || true
      tc -n "$NS_B" qdisc del dev v-ba root 2>/dev/null || true
      tc -n "$NS_A" qdisc replace dev v-ab root handle 1: netem delay 20ms
      tc -n "$NS_A" qdisc add dev v-ab parent 1:1 handle 10: tbf rate 2mbit burst 32kbit latency 80ms
      tc -n "$NS_B" qdisc replace dev v-ba root handle 1: netem delay 20ms
      tc -n "$NS_B" qdisc add dev v-ba parent 1:1 handle 10: tbf rate 2mbit burst 32kbit latency 80ms
      # Background UDP saturation across A<->B underlay to fill tbf queues.
      ip netns exec "$NS_A" "$AB_PROBE_BIN" send --bind 10.98.12.1:0 --target 10.98.12.2:41999 --pps 400 --duration-s "$dur" --payload-bytes 1200 --sent-out /dev/null >/dev/null 2>&1 &
      local bg1=$!
      ip netns exec "$NS_B" "$AB_PROBE_BIN" send --bind 10.98.12.2:0 --target 10.98.12.1:41999 --pps 400 --duration-s "$dur" --payload-bytes 1200 --sent-out /dev/null >/dev/null 2>&1 &
      local bg2=$!
      sleep "$dur"
      stop_pids "$bg1" "$bg2"
      ;;
    F7)
      ip -n "$NS_A" link set v-ab down
      sleep "$dur"
      ;;
    F8)
      local elapsed=0
      local state=0
      local step=10
      if [[ "$dur" -lt 16 ]]; then step=5; fi
      while [[ "$elapsed" -lt "$dur" ]]; do
        if [[ "$state" -eq 0 ]]; then
          tc -n "$NS_B" qdisc change dev v-ba root netem delay 100ms
          state=1
        else
          tc -n "$NS_B" qdisc change dev v-ba root netem delay 20ms
          state=0
        fi
        local rem=$((dur - elapsed))
        local sl=$((rem < step ? rem : step))
        sleep "$sl"
        elapsed=$((elapsed + sl))
      done
      ;;
    F9)
      tc -n "$NS_B" qdisc change dev v-ba root netem delay 100ms
      tc -n "$NS_C" qdisc change dev v-ca root netem delay 85ms
      sleep "$dur"
      ;;
    F10)
      ip netns exec "$NS_B" nft -f - <<'EOF'
table inet ab_fault {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname "v-ba" drop
  }
  chain forward {
    type filter hook forward priority 0; policy accept;
    oifname "v-ba" drop
  }
}
EOF
      sleep "$dur"
      ;;
  esac
}

# Build randomized trial schedule.
SCHEDULE_JSON="${OUT_DIR}/schedule.json"
python3 - "$CELLS_CSV" "$SYSTEMS_CSV" "$REPEATS" "$SEED" "$SCHEDULE_JSON" <<'PY'
import json, random, sys
cells = [c.strip() for c in sys.argv[1].split(",") if c.strip()]
systems = [s.strip() for s in sys.argv[2].split(",") if s.strip()]
repeats = int(sys.argv[3])
seed = int(sys.argv[4])
out = sys.argv[5]
items = []
for r in range(1, repeats + 1):
    block = [(c, s, r) for c in cells for s in systems]
    rng = random.Random(seed + r * 997)
    rng.shuffle(block)
    items.extend(block)
with open(out, "w", encoding="utf-8") as f:
    json.dump([{"idx": i + 1, "cell": c, "system": s, "repeat": r} for i, (c, s, r) in enumerate(items)], f, indent=2)
PY

# Record reproducible manifest.json.
python3 - "$OUT_DIR" "${WORK_DIR}/provenance.json" "$SEED" "$SMOKE" "$DOCTOR_RC" "$SCHEDULE_JSON" <<'PY'
import json, pathlib, subprocess, sys, time
out_dir, provenance_p, seed, smoke, doc_rc, sched_p = sys.argv[1:7]
def cmd_out(args):
    try:
        return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).strip()
    except Exception:
        return "unavailable"
manifest = {
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "mode": "smoke" if int(smoke) == 1 else "full",
    "seed": int(seed),
    "uname": cmd_out(["uname", "-a"]),
    "ip_version": cmd_out(["ip", "-V"]),
    "tc_version": cmd_out(["tc", "-V"]),
    "babeld_version": cmd_out(["babeld", "-V"]),
    "doctor_exit_code": int(doc_rc),
    "sysctls": {
        "nf_hooks_lwtunnel": cmd_out(["sysctl", "-n", "net.netfilter.nf_hooks_lwtunnel"]),
    },
    "qdisc_baseline_a": cmd_out(["tc", "-n", "srv6-lab-ab-a", "-s", "qdisc", "show"]),
    "schedule": json.loads(pathlib.Path(sched_p).read_text(encoding="utf-8")),
}
manifest.update(json.loads(pathlib.Path(provenance_p).read_text(encoding="utf-8")))
(pathlib.Path(out_dir) / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY

TOTAL_TRIALS="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$SCHEDULE_JSON")"
echo "=== Veer A/B Benchmark Runner: ${TOTAL_TRIALS} trials -> ${OUT_DIR} ==="

while IFS='|' read -r tidx cell sys rep; do
  IFS='|' read -r cname deg_dir or_ab or_ba <<< "$(cell_meta "$cell")"
  tname="$(printf '%03d_%s_%s_r%d' "$tidx" "$cell" "$sys" "$rep")"
  tdir="${OUT_DIR}/trials/${tname}"
  mkdir -p "$tdir"
  echo "--- Trial ${tidx}/${TOTAL_TRIALS}: cell=${cell} (${cname}) system=${sys} repeat=${rep} ---"

  start_system "$sys"

  total_dur=$((WARMUP_S + FAULT_S + RECOVERY_S))
  rx_dur=$((total_dur + 3))

  # Capture pre-trial switch counts for veer.
  sw_ab_before=0
  sw_ba_before=0
  if [[ "$sys" == "veer" ]]; then
    sw_ab_before="$(curl -sf http://127.0.0.1:19481/v1/paths | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["runtime_switches"] if d else 0)' 2>/dev/null || echo 0)"
    sw_ba_before="$(curl -sf http://127.0.0.1:19482/v1/paths | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["runtime_switches"] if d else 0)' 2>/dev/null || echo 0)"
  fi

  # Start receivers in HB (A->B) and HA (B->A).
  ip netns exec "$NS_HB" "$AB_PROBE_BIN" recv --bind 10.99.2.2:40001 --out "${tdir}/recv_ab.csv" --duration-s "$rx_dur" &
  RX_AB=$!
  ip netns exec "$NS_HA" "$AB_PROBE_BIN" recv --bind 10.99.1.2:40002 --out "${tdir}/recv_ba.csv" --duration-s "$rx_dur" &
  RX_BA=$!
  BG_PIDS=("$RX_AB" "$RX_BA")
  sleep 0.25

  # Start bidirectional OWD senders from HA->HB (tag 1) and HB->HA (tag 2).
  ip netns exec "$NS_HA" "$AB_PROBE_BIN" send --bind 10.99.1.2:0 --target 10.99.2.2:40001 --pps "$PROBE_PPS" --duration-s "$total_dur" --dir-tag 1 --sent-out "${tdir}/sent_ab.csv" &
  TX_AB=$!
  ip netns exec "$NS_HB" "$AB_PROBE_BIN" send --bind 10.99.2.2:0 --target 10.99.1.2:40002 --pps "$PROBE_PPS" --duration-s "$total_dur" --dir-tag 2 --sent-out "${tdir}/sent_ba.csv" &
  TX_BA=$!
  BG_PIDS+=("$TX_AB" "$TX_BA")

  # Optional route-change observer for babeld/static (1 Hz next-hop polling).
  OBS_PID=""
  if [[ "$sys" != "veer" ]]; then
    (
      prev_ab="" prev_ba="" cnt_ab=0 cnt_ba=0
      for _ in $(seq 1 "$total_dur"); do
        cur_ab="$(ip -n "$NS_A" route get 10.99.2.2 2>/dev/null | head -n 1 || true)"
        cur_ba="$(ip -n "$NS_B" route get 10.99.1.2 2>/dev/null | head -n 1 || true)"
        if [[ -n "$prev_ab" && "$cur_ab" != "$prev_ab" ]]; then cnt_ab=$((cnt_ab + 1)); fi
        if [[ -n "$prev_ba" && "$cur_ba" != "$prev_ba" ]]; then cnt_ba=$((cnt_ba + 1)); fi
        prev_ab="$cur_ab"; prev_ba="$cur_ba"
        echo "${cnt_ab} ${cnt_ba}" > "${tdir}/route_switches.txt"
        sleep 1
      done
    ) &
    OBS_PID=$!
    BG_PIDS+=("$OBS_PID")
  fi

  sleep "$WARMUP_S"
  FAULT_START_NS="$("$AB_PROBE_BIN" now-ns)"
  run_fault_window "$cell" "$FAULT_S"
  FAULT_END_NS="$("$AB_PROBE_BIN" now-ns)"
  restore_baseline_links
  sleep "$RECOVERY_S"

  wait "$TX_AB" "$TX_BA" 2>/dev/null || true
  sleep 0.4
  stop_pids "$RX_AB" "$RX_BA" "$OBS_PID"
  BG_PIDS=()

  sw_ab=0
  sw_ba=0
  if [[ "$sys" == "veer" ]]; then
    sw_ab_after="$(curl -sf http://127.0.0.1:19481/v1/paths | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["runtime_switches"] if d else 0)' 2>/dev/null || echo 0)"
    sw_ba_after="$(curl -sf http://127.0.0.1:19482/v1/paths | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["runtime_switches"] if d else 0)' 2>/dev/null || echo 0)"
    sw_ab=$((sw_ab_after - sw_ab_before))
    sw_ba=$((sw_ba_after - sw_ba_before))
    curl -sf http://127.0.0.1:19481/v1/events > "${tdir}/events_a.json" 2>/dev/null || true
    curl -sf http://127.0.0.1:19482/v1/events > "${tdir}/events_b.json" 2>/dev/null || true
  elif [[ -f "${tdir}/route_switches.txt" ]]; then
    read -r sw_ab sw_ba < "${tdir}/route_switches.txt" || true
  fi

  cat > "${tdir}/trial.json" <<EOF
{
  "cell_id": "${cell}",
  "cell_name": "${cname}",
  "system": "${sys}",
  "repeat": ${rep},
  "degraded_direction": "${deg_dir}",
  "oracle_ab_ms": ${or_ab},
  "oracle_ba_ms": ${or_ba},
  "probe_pps": ${PROBE_PPS},
  "fault_start_ns": ${FAULT_START_NS},
  "fault_end_ns": ${FAULT_END_NS},
  "switches_ab": ${sw_ab},
  "switches_ba": ${sw_ba}
}
EOF
  teardown_system
done < <(python3 -c 'import json,sys
for x in json.load(open(sys.argv[1])):
    print(x["idx"], x["cell"], x["system"], x["repeat"], sep="|")
' "$SCHEDULE_JSON")

python3 "${REPO_ROOT}/bench/manifest.py" verify --manifest "${OUT_DIR}/manifest.json" "${PROVENANCE_BINARIES[@]}"

echo "=== Running statistical analyzer (bench/ab/analyze.py) ==="
python3 "${SCRIPT_DIR}/analyze.py" --dir "$OUT_DIR"
echo "AB_BENCHMARK_COMPLETE: ${OUT_DIR}/summary.md"
