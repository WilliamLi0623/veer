#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Recovery regression suite: veerd must get its adjacency back, without a restart of either daemon,
# after events that are routine on real hosts. Two nodes, observe mode, no SRv6 or WireGuard needed.
#
#   RC-1: the interface of an adjacency is deleted and re-created (`wg-quick down/up`, networkd restart).
#   RC-2: a node restarts with its wall clock one hour in the past, so its boot epoch goes backwards.
#   RC-3: both nodes cold-start while the primary transport drops everything and the extra one works.
#
# Every case has its own namespaces and ports, so the cases run at the same time.
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }
# RC-2 needs the fault-inject build (VEER_FI_BOOT_EPOCH_BACK_S).
VEERD_FI_BIN="${VEERD_FI_BIN:-./target-fi/ci-fast/veerd}"
[[ -x "$VEERD_FI_BIN" ]] || { echo "ERROR: fault-inject veerd not executable at '$VEERD_FI_BIN'" >&2; exit 1; }
CASES="${CASES:-1 2 3}"

TMP_ROOT="$(mktemp -d /tmp/veer-recovery.XXXXXX)"
PID_A=""
PID_B=""

stop_node() {
  local -n pid="PID_$1"
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  pid=""
}
cleanup_netns() {
  stop_node A
  stop_node B
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
}

add_link() { # <dev> <subnet>
  ip link add "$1" netns "$NS_A" type veth peer name "$1" netns "$NS_B"
  ip -n "$NS_A" addr add "10.98.$2.1/30" dev "$1"
  ip -n "$NS_B" addr add "10.98.$2.2/30" dev "$1"
  ip -n "$NS_A" link set "$1" up
  ip -n "$NS_B" link set "$1" up
}

build() { # <number of transports>
  cleanup_netns
  local ns id peer port
  for ns in "$NS_A" "$NS_B"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done
  add_link tr1 41
  [[ "$1" -lt 2 ]] || add_link tr2 42
  for id in 1 2; do
    peer=$((3 - id))
    if [[ "$id" == 1 ]]; then ns="$NS_A"; port="$PORT_A"; else ns="$NS_B"; port="$PORT_B"; fi
    cat > "${TMP_DIR}/n${id}.toml" <<EOF
execution_mode = "observe"
route_proto = 199

[probe]
node_id = ${id}
node_name = "node-${id}"
netns = "${ns}"
probe_port = 52010
metrics_bind = "127.0.0.1:${port}"
psk_hex = "${PSK}"
probe_interval_ms = 50
mtu_interval_s = 10
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = ${peer}
peer_name = "node-${peer}"
iface = "tr1"
configured_mtu = 1420
local_addr = "10.98.41.${id}"
remote_addr = "10.98.41.${peer}"
capacity_mbps = 1000.0
EOF
    [[ "$1" -lt 2 ]] || cat >> "${TMP_DIR}/n${id}.toml" <<EOF

[[probe.adjacencies.transports]]
id = 2
name = "alt"
iface = "tr2"
configured_mtu = 1420
local_addr = "10.98.42.${id}"
remote_addr = "10.98.42.${peer}"
EOF
  done
}

start_node() { # <A|B> [ENV=VALUE]
  local -n pid="PID_$1"
  local id=1
  [[ "$1" == A ]] || id=2
  env "${2:-VEER_RC=1}" "$VEERD_FI_BIN" --config "${TMP_DIR}/n${id}.toml" >>"${TMP_DIR}/n${id}.log" 2>&1 &
  pid="$!"
}

# Both directed edges are usable in the graph of each given node (default: both nodes), which needs
# probes and LSAs both ways.
adjacency_ok() {
  [[ $# -gt 0 ]] || set -- "$PORT_A" "$PORT_B"
  python3 - "$@" <<'PY' 2>/dev/null
import json, sys, urllib.request
for port in sys.argv[1:]:
    g = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/graph", timeout=1).read())
    up = {(e["src"], e["dst"]) for e in g["edges"] if not e["link_down"]}
    if not {(1, 2), (2, 1)} <= up:
        sys.exit(1)
PY
}

wait_adjacency() { # <label> <limit s>
  local start="$SECONDS"
  until adjacency_ok; do
    if (( SECONDS - start >= $2 )); then
      echo "FAIL [$1]: adjacency not usable on both nodes within $2 s" >&2
      for p in "$PORT_A" "$PORT_B"; do
        curl -s --max-time 2 "http://127.0.0.1:${p}/v1/graph" >&2 || true
        echo >&2
        curl -s --max-time 2 "http://127.0.0.1:${p}/metrics" \
          | grep -E '^te_[a-z_]*(stale|replay|auth|rebind|epoch)[a-z_]*' >&2 || true
      done
      tail -n 15 "${TMP_DIR}"/n?.log >&2 || true
      exit 1
    fi
    sleep 0.2
  done
  echo "  $1: adjacency usable on both nodes after $((SECONDS - start)) s"
}

wait_down() { # <label>; looks at A only, because B may be the node that was stopped
  local start="$SECONDS"
  while adjacency_ok "$PORT_A"; do
    (( SECONDS - start < 15 )) || { echo "FAIL [$1]: outage was never detected" >&2; exit 1; }
    sleep 0.2
  done
}

PSK="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

run_case() {
  NS_A="srv6-lab-rc$1-a"
  NS_B="srv6-lab-rc$1-b"
  PORT_A=$((19680 + $1 * 2))
  PORT_B=$((PORT_A + 1))
  TMP_DIR="${TMP_ROOT}/rc$1"
  mkdir -p "$TMP_DIR"
  trap cleanup_netns EXIT
  case "$1" in
    1)
      echo "=== [RC-1] Adjacency interface deleted and re-created under running daemons ==="
      build 1; start_node A; start_node B
      wait_adjacency "RC-1 start" 20
      ip -n "$NS_A" link del tr1
      wait_down "RC-1"
      add_link tr1 41
      wait_adjacency "RC-1 re-created" 15
      # Again while both daemons are frozen, so that neither can observe the interface being absent.
      kill -STOP "$PID_A" "$PID_B"
      ip -n "$NS_A" link del tr1
      add_link tr1 41
      kill -CONT "$PID_A" "$PID_B"
      for _ in $(seq 1 25); do
        [[ "$(grep -c '^LINK_RECREATED: tr1' "${TMP_DIR}/n1.log")" -ge 2 ]] && break
        sleep 0.2
      done
      [[ "$(grep -c '^LINK_RECREATED: tr1' "${TMP_DIR}/n1.log")" -eq 2 ]] \
        || { echo "FAIL [RC-1]: unseen re-creation was not handled" >&2; cat "${TMP_DIR}/n1.log" >&2; exit 1; }
      sleep 3
      wait_adjacency "RC-1 unseen outage" 15
      ;;
    2)
      echo "=== [RC-2] Node B restarts with its clock one hour in the past ==="
      build 1; start_node A; start_node B
      wait_adjacency "RC-2 start" 20
      stop_node B
      wait_down "RC-2"
      start_node B VEER_FI_BOOT_EPOCH_BACK_S=3600
      wait_adjacency "RC-2 restarted" 15
      ;;
    3)
      echo "=== [RC-3] Cold start with the primary transport black-holed ==="
      build 2
      tc -n "$NS_A" qdisc add dev tr1 root netem loss 100%
      tc -n "$NS_B" qdisc add dev tr1 root netem loss 100%
      start_node A; start_node B
      wait_adjacency "RC-3 cold start" 20
      ;;
    *) echo "ERROR: unknown case '$1'" >&2; exit 1 ;;
  esac
  echo "PASS [RC-$1]"
}

declare -A JOBS
for c in $CASES; do
  ( run_case "$c" ) >"${TMP_ROOT}/rc${c}.out" 2>&1 &
  JOBS[$c]="$!"
done
trap 'kill "${JOBS[@]}" 2>/dev/null || true; wait || true; rm -rf "$TMP_ROOT"' EXIT
failed=0
for c in $CASES; do
  wait "${JOBS[$c]}" || failed=$((failed + 1))
  cat "${TMP_ROOT}/rc${c}.out"
done
(( failed == 0 )) || { echo "RECOVERY_NETNS = FAIL (${failed} case(s))" >&2; exit 1; }
echo "RECOVERY_NETNS = PASS"
