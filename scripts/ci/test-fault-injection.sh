#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Automated 6-scenario fault-injection and zero-contamination test suite for veer v0.3.0 T2 CI.
#
# Scenarios verified on real Linux kernels (>= 6.12):
#   1) SIGKILL crash & restart: active routes survive crash; boot_routes preserved pre-convergence;
#      injected proto-199 orphan v4/v6 routes, policy rule, and nexthop cleaned post-convergence.
#   2) Netlink failure injection (VEER_FI_NETLINK with fault-inject build) + natural kernel ENODEV:
#      2PC does not commit on ENOBUFS, in_sync drops to 0, apply_errors increments, next tick self-heals;
#      deleting & recreating sr0 triggers live ENODEV ifindex refresh and self-heals.
#   3) Network partition & LSA expiry: nft drops UDP 52010 unidirectionally on C for > lsa_ttl_s;
#      A expires C-originated edges while keeping A<->B traffic alive, then recovers after nft flush.
#   4) --rollback cleanliness: zero residual proto-199 v4/v6 routes, rules, and nexthops while
#      preserving RTPROT_STATIC (proto 4) IPv6 neighbor locator routes.
#   5) Host root netns zero-contamination invariant: root v4/v6 routes, v4/v6 rules, nft ruleset,
#      and net.netfilter.nf_hooks_lwtunnel are byte-for-byte identical before and after the full suite.
#   6) Observe & Simulate zero-write invariant under injected asymmetric delay:
#      te_write_blocked_total == 0, kernel route/rule tables byte-for-byte identical,
#      and /v1/plan transitions planned_hops [2, 1] -> [2, 3, 1] without touching the kernel.
#
# Usage:
#   sudo VEERD_BIN=./target/ci-fast/veerd \
#        VEERD_FI_BIN=./target-fi/ci-fast/veerd \
#        VEERCTL_BIN=./target/ci-fast/veerctl \
#        ./scripts/ci/test-fault-injection.sh
set -euo pipefail
# Pipe `ip ... show` into `grep PATTERN >/dev/null`, not `grep -q`: -q exits on the first match, and if `ip`
# is still writing it dies of SIGPIPE, which pipefail + errexit turn into a random exit 141.

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

for tool in ip tc nft curl python3 ping sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: missing required command '$tool'" >&2
    exit 1
  fi
done

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERD_FI_BIN="${VEERD_FI_BIN:-./target-fi/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-./target/ci-fast/veerctl}"

for b in "$VEERD_BIN" "$VEERD_FI_BIN" "$VEERCTL_BIN"; do
  if [[ ! -x "$b" ]]; then
    echo "ERROR: required binary not executable: $b" >&2
    exit 1
  fi
done

# Binary hygiene guard: standard veerd/veerctl must NEVER contain VEER_FI strings,
# whereas fault-inject build MUST contain VEER_FI_NETLINK.
if grep -a -q "VEER_FI" "$VEERD_BIN"; then
  echo "FAIL: standard VEERD_BIN ($VEERD_BIN) contains VEER_FI fault-injection symbols!" >&2
  exit 1
fi
if grep -a -q "VEER_FI" "$VEERCTL_BIN"; then
  echo "FAIL: VEERCTL_BIN ($VEERCTL_BIN) contains VEER_FI fault-injection symbols!" >&2
  exit 1
fi
if ! grep -a -q "VEER_FI_NETLINK" "$VEERD_FI_BIN"; then
  echo "FAIL: VEERD_FI_BIN ($VEERD_FI_BIN) was not built with --features fault-inject!" >&2
  exit 1
fi
echo "OK: binary hygiene verified (0 VEER_FI in standard binaries; present in VEERD_FI_BIN)."

NS_A="srv6-lab-fi-a"
NS_B="srv6-lab-fi-b"
NS_C="srv6-lab-fi-c"
WORK_DIR="$(mktemp -d /tmp/veer-fi.XXXXXX)"
chmod 700 "$WORK_DIR"

PID_A=""
PID_B=""
PID_C=""

stop_pid() {
  local p="${1:-}"
  if [[ -n "$p" ]]; then
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  fi
}

cleanup_netns() {
  set +e
  stop_pid "$PID_A"; PID_A=""
  stop_pid "$PID_B"; PID_B=""
  stop_pid "$PID_C"; PID_C=""
  for ns in "$NS_A" "$NS_B" "$NS_C"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}

cleanup_all() {
  cleanup_netns
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup_all EXIT

snapshot_root_netns() {
  local out="$1"
  local ignore_protos="${IGNORE_ROOT_PROTOS:-}"
  {
    echo "=== ip route ==="
    if [[ -n "$ignore_protos" ]]; then
      ip route show table all | grep -vE "proto (${ignore_protos//,/|})([[:space:]]|$)" | sort
    else
      ip route show table all | sort
    fi
    echo "=== ip -6 route ==="
    if [[ -n "$ignore_protos" ]]; then
      ip -6 route show table all | grep -vE "proto (${ignore_protos//,/|})([[:space:]]|$)" | sort
    else
      ip -6 route show table all | sort
    fi
    echo "=== ip rule ==="
    if [[ -n "$ignore_protos" ]]; then
      ip -d rule show | grep -vE "proto (${ignore_protos//,/|})([[:space:]]|$)"
    else
      ip rule show
    fi
    echo "=== ip -6 rule ==="
    if [[ -n "$ignore_protos" ]]; then
      ip -d -6 rule show | grep -vE "proto (${ignore_protos//,/|})([[:space:]]|$)"
    else
      ip -6 rule show
    fi
    echo "=== nft ruleset (stateless) ==="
    nft -s list ruleset 2>/dev/null || true
    echo "=== nf_hooks_lwtunnel ==="
    sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo missing
  } > "$out"
}

snapshot_ns_tables() {
  local ns="$1"
  local out="$2"
  {
    echo "=== v4 routes ==="
    ip -n "$ns" route show table all | sort
    echo "=== v6 routes ==="
    ip -n "$ns" -6 route show table all | sort
    echo "=== v4 rules ==="
    ip -n "$ns" rule show
    echo "=== v6 rules ==="
    ip -n "$ns" -6 rule show
  } > "$out"
}

wait_api() {
  local port="$1"
  for _ in $(seq 1 40); do
    curl -fsS --max-time 1 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1 && return 0
    sleep 0.25
  done
  return 1
}

vrf_ping_a_to_b() {
  ip netns exec "$NS_A" ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 2 -i 0.1 -W 1 10.99.2.1 >/dev/null 2>&1
}

count_rules_for_proto() {
  local ns="$1"
  local fam_flag="$2"
  local proto="$3"
  ip -j -d -n "$ns" "$fam_flag" rule show | python3 -c 'import json,sys; p=int(sys.argv[1]); t={str(p), f"0x{p:x}"}; rs=json.load(sys.stdin); print(sum(1 for r in rs if str(r.get("protocol","")).lower() in t))' "$proto"
}

# ---------------------------------------------------------------------------
# Pre-suite host root netns snapshot (Test 5 invariant)
# ---------------------------------------------------------------------------
# Load vrf/netem modules before taking root snapshot (modprobe does not mutate routes/rules).
modprobe vrf 2>/dev/null || true
modprobe sch_netem 2>/dev/null || true
snapshot_root_netns "${WORK_DIR}/root-before.txt"

# ---------------------------------------------------------------------------
# Build 3-node isolated SRv6 uSID netns testbed (srv6-lab-fi-{a,b,c})
# ---------------------------------------------------------------------------
for ns in "$NS_A" "$NS_B" "$NS_C"; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -q -w \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.ipv4.ip_forward=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add vrf-c10 type vrf table 1010
  ip -n "$ns" link set vrf-c10 up
  ip netns exec "$ns" sysctl -q -w net.vrf.strict_mode=1
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1010
done

ip -n "$NS_A" -6 route replace fd7e:7e00:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_B" -6 route replace fd7e:7e00:2::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_C" -6 route replace fd7e:7e00:3::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0

ip -n "$NS_A" addr add fd7e:7e00:1::1/128 dev sr0
ip -n "$NS_B" addr add fd7e:7e00:2::1/128 dev sr0
ip -n "$NS_C" addr add fd7e:7e00:3::1/128 dev sr0
ip -n "$NS_A" sr tunsrc set fd7e:7e00:1::1
ip -n "$NS_B" sr tunsrc set fd7e:7e00:2::1
ip -n "$NS_C" sr tunsrc set fd7e:7e00:3::1

ip -n "$NS_A" -6 route replace fd7e:7e00:1:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
ip -n "$NS_B" -6 route replace fd7e:7e00:2:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10
ip -n "$NS_C" -6 route replace fd7e:7e00:3:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-c10

for ns in "$NS_A" "$NS_B" "$NS_C"; do
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
done

ip -n "$NS_A" link add svc10 type dummy
ip -n "$NS_A" link set svc10 master vrf-c10 up
ip -n "$NS_A" addr add 10.99.1.1/24 dev svc10
ip -n "$NS_B" link add svc10 type dummy
ip -n "$NS_B" link set svc10 master vrf-c10 up
ip -n "$NS_B" addr add 10.99.2.1/24 dev svc10

# A <-> B (20ms each way)
ip -n "$NS_A" link add v-ab type veth peer name v-ba netns "$NS_B"
ip -n "$NS_A" addr add 10.98.12.1/30 dev v-ab
ip -n "$NS_B" addr add 10.98.12.2/30 dev v-ba
ip -n "$NS_A" -6 addr add fd7e:98:12::1/64 nodad dev v-ab
ip -n "$NS_B" -6 addr add fd7e:98:12::2/64 nodad dev v-ba
ip -n "$NS_A" link set v-ab up
ip -n "$NS_B" link set v-ba up
tc -n "$NS_A" qdisc add dev v-ab root netem delay 20ms
tc -n "$NS_B" qdisc add dev v-ba root netem delay 20ms

# A <-> C (15ms each way)
ip -n "$NS_A" link add v-ac type veth peer name v-ca netns "$NS_C"
ip -n "$NS_A" addr add 10.98.13.1/30 dev v-ac
ip -n "$NS_C" addr add 10.98.13.2/30 dev v-ca
ip -n "$NS_A" -6 addr add fd7e:98:13::1/64 nodad dev v-ac
ip -n "$NS_C" -6 addr add fd7e:98:13::2/64 nodad dev v-ca
ip -n "$NS_A" link set v-ac up
ip -n "$NS_C" link set v-ca up
tc -n "$NS_A" qdisc add dev v-ac root netem delay 15ms
tc -n "$NS_C" qdisc add dev v-ca root netem delay 15ms

# C <-> B (15ms each way)
ip -n "$NS_C" link add v-cb type veth peer name v-bc netns "$NS_B"
ip -n "$NS_C" addr add 10.98.23.1/30 dev v-cb
ip -n "$NS_B" addr add 10.98.23.2/30 dev v-bc
ip -n "$NS_C" -6 addr add fd7e:98:23::1/64 nodad dev v-cb
ip -n "$NS_B" -6 addr add fd7e:98:23::2/64 nodad dev v-bc
ip -n "$NS_C" link set v-cb up
ip -n "$NS_B" link set v-bc up
tc -n "$NS_C" qdisc add dev v-cb root netem delay 15ms
tc -n "$NS_B" qdisc add dev v-bc root netem delay 15ms

ip netns exec "$NS_A" sysctl -q -w net.ipv6.conf.v-ab.seg6_enabled=1 net.ipv6.conf.v-ac.seg6_enabled=1
ip netns exec "$NS_B" sysctl -q -w net.ipv6.conf.v-ba.seg6_enabled=1 net.ipv6.conf.v-bc.seg6_enabled=1
ip netns exec "$NS_C" sysctl -q -w net.ipv6.conf.v-ca.seg6_enabled=1 net.ipv6.conf.v-cb.seg6_enabled=1

# Install neighbor locator routes with explicit RTPROT_STATIC (proto 4) to verify --rollback preservation.
ip -n "$NS_A" -6 route replace fd7e:7e00:2::/48 proto 4 via fd7e:98:12::2 dev v-ab
ip -n "$NS_A" -6 route replace fd7e:7e00:3::/48 proto 4 via fd7e:98:13::2 dev v-ac
ip -n "$NS_B" -6 route replace fd7e:7e00:1::/48 proto 4 via fd7e:98:12::1 dev v-ba
ip -n "$NS_B" -6 route replace fd7e:7e00:3::/48 proto 4 via fd7e:98:23::1 dev v-bc
ip -n "$NS_C" -6 route replace fd7e:7e00:1::/48 proto 4 via fd7e:98:13::1 dev v-ca
ip -n "$NS_C" -6 route replace fd7e:7e00:2::/48 proto 4 via fd7e:98:23::2 dev v-cb

PSK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

cat > "${WORK_DIR}/a.toml" <<EOF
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
min_hold_s = 3
max_hold_s = 20
decay_s = 20
manage_fwmark_rules = true
manage_locator_routes = false

[probe]
node_id = 1
node_name = "fi-a"
netns = "${NS_A}"
probe_port = 52010
metrics_bind = "127.0.0.1:19381"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 6

[[probe.adjacencies]]
peer_id = 2
peer_name = "fi-b"
iface = "v-ab"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "fi-c"
iface = "v-ac"
local_addr = "10.98.13.1"
remote_addr = "10.98.13.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[policies]]
name = "a-to-b-c10"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.99.2.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF

cat > "${WORK_DIR}/b.toml" <<EOF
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
min_hold_s = 3
max_hold_s = 20
decay_s = 20
manage_fwmark_rules = true
manage_locator_routes = false

[probe]
node_id = 2
node_name = "fi-b"
netns = "${NS_B}"
probe_port = 52010
metrics_bind = "127.0.0.1:19382"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 6

[[probe.adjacencies]]
peer_id = 1
peer_name = "fi-a"
iface = "v-ba"
local_addr = "10.98.12.2"
remote_addr = "10.98.12.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "fi-c"
iface = "v-bc"
local_addr = "10.98.23.2"
remote_addr = "10.98.23.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[policies]]
name = "b-to-a-c10"
endpoint = 1
color = 10
objective = "min-latency"
dst_prefix = "10.99.1.0/24"
table_id = 1010
max_loss_ratio = 0.05
EOF

cat > "${WORK_DIR}/c.toml" <<EOF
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
node_name = "fi-c"
netns = "${NS_C}"
probe_port = 52010
metrics_bind = "127.0.0.1:19383"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 6

[[probe.adjacencies]]
peer_id = 1
peer_name = "fi-a"
iface = "v-ca"
local_addr = "10.98.13.2"
remote_addr = "10.98.13.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 2
peer_name = "fi-b"
iface = "v-cb"
local_addr = "10.98.23.1"
remote_addr = "10.98.23.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0
EOF

chmod 600 "${WORK_DIR}/a.toml" "${WORK_DIR}/b.toml" "${WORK_DIR}/c.toml"

start_agent() {
  local node="$1"
  shift
  local bin="$VEERD_BIN"
  if [[ "${1:-}" == "--fi" ]]; then
    bin="$VEERD_FI_BIN"
    shift
  fi
  "$bin" --config "${WORK_DIR}/${node}.toml" "$@" >"${WORK_DIR}/${node}.log" 2>&1 &
  local pid=$!
  case "$node" in
    a) PID_A="$pid" ;;
    b) PID_B="$pid" ;;
    c) PID_C="$pid" ;;
  esac
}

# Launch A, B, C
start_agent a
start_agent b
start_agent c
wait_api 19381 && wait_api 19382 && wait_api 19383

wait_converged_ab() {
  for _ in $(seq 1 25); do
    if python3 - <<'PY'
import json, urllib.request
try:
    pa = json.loads(urllib.request.urlopen("http://127.0.0.1:19381/v1/paths", timeout=1).read())
    pb = json.loads(urllib.request.urlopen("http://127.0.0.1:19382/v1/paths", timeout=1).read())
    if pa and pb and pa[0]["active_hops"] == [1, 2] and pa[0]["in_sync"] and pb[0]["active_hops"] == [2, 1] and pb[0]["in_sync"]:
        raise SystemExit(0)
except Exception:
    pass
raise SystemExit(1)
PY
    then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

wait_converged_ab || { echo "FAIL: initial convergence failed" >&2; cat "${WORK_DIR}/a.log" >&2; exit 1; }
vrf_ping_a_to_b || { echo "FAIL: initial VRF SRv6 ping failed" >&2; exit 1; }

# ===========================================================================
# TEST 1: SIGKILL crash & restart + full startup orphan cleanup
# ===========================================================================
echo "=== [1/6] SIGKILL crash & restart + startup orphan cleanup ==="
kill -9 "$PID_A" 2>/dev/null || true
wait "$PID_A" 2>/dev/null || true
PID_A=""

# Data plane must remain live while daemon is dead!
ip -n "$NS_A" route show table 1010 proto 199 | grep "10.99.2.0/24" >/dev/null
vrf_ping_a_to_b || { echo "FAIL: VRF ping broke while veerd was dead after SIGKILL" >&2; exit 1; }

# Inject 4 proto-199 orphans while A is down (v4 route, v6 route, v4 rule, nexthop).
ip -n "$NS_A" route replace 10.250.99.0/24 table 1010 proto 199 dev sr0
ip -n "$NS_A" -6 route replace blackhole fd7e:7e00:99::/48 table main proto 199
ip -n "$NS_A" rule add pref 888 fwmark 0x999 lookup 1010 protocol 199
ip -n "$NS_A" nexthop add id 9999 dev sr0 proto 199

ip -n "$NS_A" route show table 1010 proto 199 | grep "10.250.99.0/24" >/dev/null
ip -n "$NS_A" -6 route show table main proto 199 | grep "fd7e:7e00:99::/48" >/dev/null
ip -d -n "$NS_A" rule show | grep "888:" >/dev/null
ip -n "$NS_A" nexthop show proto 199 | grep "id 9999" >/dev/null

# Restart A and wait for startup orphan reconciliation after convergence.
start_agent a
wait_api 19381
cleaned=0
for _ in $(seq 1 30); do
  o_v4="$(ip -n "$NS_A" route show table 1010 proto 199 | grep -c "10.250.99.0/24" || true)"
  o_v6="$(ip -n "$NS_A" -6 route show table main proto 199 | grep -c "fd7e:7e00:99::/48" || true)"
  o_ru="$(ip -d -n "$NS_A" rule show | grep -c "^888:" || true)"
  o_nh="$(ip -n "$NS_A" nexthop show proto 199 | grep -c "id 9999" || true)"
  if [[ "$o_v4" -eq 0 && "$o_v6" -eq 0 && "$o_ru" -eq 0 && "$o_nh" -eq 0 ]]; then
    cleaned=1
    break
  fi
  sleep 0.5
done
if [[ "$cleaned" -ne 1 ]]; then
  echo "FAIL: startup orphan reconciliation left residuals (v4=$o_v4 v6=$o_v6 rule=$o_ru nh=$o_nh)" >&2
  cat "${WORK_DIR}/a.log" >&2
  exit 1
fi
ip -n "$NS_A" route show table 1010 proto 199 | grep "10.99.2.0/24" >/dev/null
vrf_ping_a_to_b || { echo "FAIL: VRF ping failed after restart/orphan cleanup" >&2; exit 1; }
echo "PASS [1/6]: SIGKILL data-plane survival + v4/v6/rule/nexthop orphan cleanup verified."

# ===========================================================================
# TEST 2: Netlink failure injection (ENOBUFS) + natural kernel ENODEV
# ===========================================================================
echo "=== [2/6] Netlink fault injection (VEER_FI_NETLINK=ENOBUFS) & live ENODEV ==="
stop_pid "$PID_A"; PID_A=""
"$VEERD_BIN" --config "${WORK_DIR}/a.toml" --rollback

# Inject ENOBUFS on the first 2 IPv4 RTM_NEWROUTE attempts so 2PC refuses to commit,
# apply_errors increments, in_sync drops to 0, and attempt 3 self-heals cleanly.
VEER_FI_NETLINK="fail:RTM_NEWROUTE_V4:nth=1:count=2:errno=ENOBUFS" start_agent a --fi
wait_api 19381

saw_err_and_no_commit=0
healed=0
for _ in $(seq 1 40); do
  met="$(curl -sf http://127.0.0.1:19381/metrics 2>/dev/null || true)"
  paths="$(curl -sf http://127.0.0.1:19381/v1/paths 2>/dev/null || true)"
  state="$(python3 - "$met" "$paths" <<'PY'
import json, re, sys
met, paths_raw = sys.argv[1], sys.argv[2]
m_err = re.search(r'^te_dataplane_apply_errors_total\s+(\d+)', met, re.M)
err_cnt = int(m_err.group(1)) if m_err else 0
paths = json.loads(paths_raw) if paths_raw else []
if not paths:
    print("WAIT")
    raise SystemExit(0)
p = paths[0]
if err_cnt >= 1 and (not p["in_sync"]) and p["active_hops"] == []:
    print("DESYNC_UNCOMMITTED")
elif err_cnt >= 2 and p["in_sync"] and p["active_hops"] == [1, 2]:
    print("HEALED")
else:
    print(f"PROGRESS err={err_cnt} in_sync={p['in_sync']} hops={p['active_hops']}")
PY
)"
  if [[ "$state" == "DESYNC_UNCOMMITTED" ]]; then
    saw_err_and_no_commit=1
  elif [[ "$state" == "HEALED" ]]; then
    healed=1
    break
  fi
  sleep 0.35
done
if [[ "$healed" -ne 1 || "$saw_err_and_no_commit" -ne 1 ]]; then
  echo "FAIL: VEER_FI_NETLINK ENOBUFS 2PC non-commit or self-heal failed (saw_desync=$saw_err_and_no_commit healed=$healed)" >&2
  cat "${WORK_DIR}/a.log" >&2
  exit 1
fi
vrf_ping_a_to_b || { echo "FAIL: VRF ping failed after ENOBUFS self-heal" >&2; exit 1; }
echo "  ENOBUFS 2PC non-commit (saw_desync=$saw_err_and_no_commit) + self-heal OK."

# Natural kernel ENODEV: delete & recreate sr0 so cached ifindex goes stale, then trigger route rewrite.
old_sr_idx="$(ip -n "$NS_A" -o link show sr0 | awk -F: '{print $1}')"
ip -n "$NS_A" link del sr0
ip -n "$NS_A" link add sr0 type dummy
ip -n "$NS_A" link set sr0 up
ip -n "$NS_A" -6 route replace fd7e:7e00:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n "$NS_A" addr add fd7e:7e00:1::1/128 dev sr0
ip -n "$NS_A" sr tunsrc set fd7e:7e00:1::1
new_sr_idx="$(ip -n "$NS_A" -o link show sr0 | awk -F: '{print $1}')"
test "$old_sr_idx" != "$new_sr_idx"

# Wait for periodic audit / self-heal (<= 15s) to detect deleted route on old sr0, hit ENODEV,
# refresh ifindex cache, and reinstall route on new sr0.
enodev_healed=0
for _ in $(seq 1 40); do
  if ip -n "$NS_A" route show table 1010 proto 199 | grep "10.99.2.0/24" >/dev/null && vrf_ping_a_to_b; then
    enodev_healed=1
    break
  fi
  sleep 0.5
done
if [[ "$enodev_healed" -ne 1 ]]; then
  echo "FAIL: natural ENODEV sr0 recreate did not self-heal (old_idx=$old_sr_idx new_idx=$new_sr_idx)" >&2
  cat "${WORK_DIR}/a.log" >&2
  exit 1
fi
echo "PASS [2/6]: VEER_FI_NETLINK ENOBUFS 2PC + natural ENODEV (sr0 idx ${old_sr_idx}->${new_sr_idx}) self-heal verified."

# Switch A back to standard (non-FI) binary for remaining tests.
stop_pid "$PID_A"; PID_A=""
start_agent a
wait_api 19381

# ===========================================================================
# TEST 3: Network partition & LSA expiry (nft unidirectional UDP 52010 drop)
# ===========================================================================
echo "=== [3/6] Network partition & LSA expiry (nft drop UDP 52010 > lsa_ttl_s=6s) ==="
# Confirm A currently sees C-originated edges (* -> 3) in /v1/graph.
saw_c=0
for _ in $(seq 1 20); do
  if curl -sf http://127.0.0.1:19381/v1/graph | python3 -c 'import json,sys; g=json.load(sys.stdin); sys.exit(0 if any(e["dst"]==3 for e in g.get("edges",[])) else 1)'; then
    saw_c=1
    break
  fi
  sleep 0.5
done
test "$saw_c" -eq 1

# Unidirectionally drop C's outbound UDP 52010 packets (probes + LSAs).
ip netns exec "$NS_C" nft -f - <<'EOF'
table inet fi_part {
  chain output {
    type filter hook output priority 0; policy accept;
    udp dport 52010 drop
  }
}
EOF

# Wait for C-originated edges (* -> 3) to expire past lsa_ttl_s=6s.
expired=0
for _ in $(seq 1 24); do
  if curl -sf http://127.0.0.1:19381/v1/graph | python3 -c 'import json,sys; g=json.load(sys.stdin); sys.exit(0 if not any(e["dst"]==3 for e in g.get("edges",[])) else 1)'; then
    expired=1
    break
  fi
  sleep 0.5
done
if [[ "$expired" -ne 1 ]]; then
  echo "FAIL: C-originated edges did not expire after partition > lsa_ttl_s" >&2
  curl -s http://127.0.0.1:19381/v1/graph >&2 || true
  exit 1
fi
# Direct A<->B traffic must remain unaffected during C partition.
vrf_ping_a_to_b || { echo "FAIL: direct A<->B ping failed during C partition" >&2; exit 1; }

# Heal partition and verify C's LSAs repopulate cleanly.
ip netns exec "$NS_C" nft delete table inet fi_part
recovered=0
for _ in $(seq 1 20); do
  if curl -sf http://127.0.0.1:19381/v1/graph | python3 -c 'import json,sys; g=json.load(sys.stdin); sys.exit(0 if any(e["dst"]==3 for e in g.get("edges",[])) else 1)'; then
    recovered=1
    break
  fi
  sleep 0.5
done
if [[ "$recovered" -ne 1 ]]; then
  echo "FAIL: C-originated edges did not recover after removing nft partition" >&2
  exit 1
fi
echo "PASS [3/6]: unidirectional UDP 52010 partition expired C LSAs and recovered cleanly."

# ===========================================================================
# TEST 4: --rollback cleanliness (zero proto 199 residuals, proto 4 intact)
# ===========================================================================
echo "=== [4/6] --rollback cleanliness & RTPROT_STATIC (proto 4) preservation ==="
stop_pid "$PID_A"; PID_A=""
"$VEERD_BIN" --config "${WORK_DIR}/a.toml" --rollback

r4="$(ip -n "$NS_A" route show table all proto 199 | wc -l)"
r6="$(ip -n "$NS_A" -6 route show table all proto 199 | wc -l)"
ru4="$(count_rules_for_proto "$NS_A" -4 199)"
ru6="$(count_rules_for_proto "$NS_A" -6 199)"
nh="$(ip -n "$NS_A" nexthop show proto 199 | wc -l)"
if [[ "$r4" -ne 0 || "$r6" -ne 0 || "$ru4" -ne 0 || "$ru6" -ne 0 || "$nh" -ne 0 ]]; then
  echo "FAIL: --rollback left proto 199 residuals (v4=$r4 v6=$r6 ru4=$ru4 ru6=$ru6 nh=$nh)" >&2
  exit 1
fi
# Static proto 4 neighbor locators MUST remain intact!
ip -n "$NS_A" -6 route show proto 4 | grep "fd7e:7e00:2::/48" >/dev/null
ip -n "$NS_A" -6 route show proto 4 | grep "fd7e:7e00:3::/48" >/dev/null
echo "PASS [4/6]: --rollback cleared all proto 199 state while preserving proto 4 static locators."

# Restart A so B has both A and C peers live for Test 6.
start_agent a
wait_api 19381

# ===========================================================================
# TEST 6: Observe & Simulate zero-write invariant under asymmetric delay
# ===========================================================================
echo "=== [6/6] Observe & Simulate zero-write invariant under asymmetric +80 ms delay ==="
stop_pid "$PID_B"; PID_B=""
"$VEERD_BIN" --config "${WORK_DIR}/b.toml" --rollback
snapshot_ns_tables "$NS_B" "${WORK_DIR}/b-before.txt"

# 6a) Observe mode under baseline
start_agent b --mode observe
wait_api 19382
sleep 2.5
curl -sf http://127.0.0.1:19382/metrics > "${WORK_DIR}/b-obs-met.txt"
"$VEERCTL_BIN" plan --agent-url http://127.0.0.1:19382 > "${WORK_DIR}/b-obs-plan.json"
stop_pid "$PID_B"; PID_B=""

python3 - "${WORK_DIR}/b-obs-met.txt" "${WORK_DIR}/b-obs-plan.json" <<'PY'
import json, sys
met = open(sys.argv[1]).read()
plan = json.load(open(sys.argv[2]))
assert "te_execution_mode 0\n" in met, "expected te_execution_mode 0"
assert "te_write_blocked_total 0\n" in met, "expected te_write_blocked_total 0"
assert plan["execution_mode"] == "observe" and plan["write_blocked_total"] == 0, plan
PY
snapshot_ns_tables "$NS_B" "${WORK_DIR}/b-after-obs.txt"
diff -u "${WORK_DIR}/b-before.txt" "${WORK_DIR}/b-after-obs.txt"

# 6b) Simulate mode: baseline [2, 1] -> inject +80ms on B->A -> planned switch [2, 3, 1] with ZERO writes
start_agent b --mode simulate
wait_api 19382
sim_base=0
for _ in $(seq 1 25); do
  if "$VEERCTL_BIN" plan --agent-url http://127.0.0.1:19382 | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(0 if p["policies"] and p["policies"][0]["planned_hops"]==[2,1] and p["policies"][0]["diff_status"]=="missing" else 1)' 2>/dev/null; then
    sim_base=1
    break
  fi
  sleep 0.5
done
if [[ "$sim_base" -ne 1 ]]; then
  echo "FAIL: Simulate mode did not compute baseline planned_hops=[2,1]" >&2
  "$VEERCTL_BIN" plan --agent-url http://127.0.0.1:19382 >&2 || true
  exit 1
fi

# Inject +80 ms ONLY on B -> A
tc -n "$NS_B" qdisc change dev v-ba root netem delay 100ms
sim_switched=0
for _ in $(seq 1 35); do
  if "$VEERCTL_BIN" plan --agent-url http://127.0.0.1:19382 | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(0 if p["policies"] and p["policies"][0]["planned_hops"]==[2,3,1] and p["planned_switches_total"]>=1 and p["write_blocked_total"]==0 else 1)' 2>/dev/null; then
    sim_switched=1
    break
  fi
  sleep 0.5
done
curl -sf http://127.0.0.1:19382/metrics > "${WORK_DIR}/b-sim-met.txt"
"$VEERCTL_BIN" plan --agent-url http://127.0.0.1:19382 > "${WORK_DIR}/b-sim-plan.json" || true
stop_pid "$PID_B"; PID_B=""

if [[ "$sim_switched" -ne 1 ]]; then
  echo "FAIL: Simulate mode did not plan asymmetric switch [2,3,1]" >&2
  cat "${WORK_DIR}/b-sim-plan.json" >&2 || true
  cat "${WORK_DIR}/b.log" >&2
  exit 1
fi
grep -q '^te_execution_mode 1$' "${WORK_DIR}/b-sim-met.txt"
grep -q '^te_write_blocked_total 0$' "${WORK_DIR}/b-sim-met.txt"
snapshot_ns_tables "$NS_B" "${WORK_DIR}/b-after-sim.txt"
diff -u "${WORK_DIR}/b-before.txt" "${WORK_DIR}/b-after-sim.txt"
echo "PASS [6/6]: Observe & Simulate modes kept kernel tables byte-identical with te_write_blocked_total=0."

# ===========================================================================
# TEST 5: Host root netns zero-contamination invariant
# ===========================================================================
echo "=== [5/6] Host root netns zero-contamination invariant ==="
cleanup_netns
snapshot_root_netns "${WORK_DIR}/root-after.txt"
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"; then
  echo "FAIL: host root netns state changed during fault-injection suite!" >&2
  exit 1
fi
echo "PASS [5/6]: host root netns routes, rules, nftables, and nf_hooks_lwtunnel byte-identical."
echo "ALL_6_FAULT_INJECTION_TESTS_PASSED"
