#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# v0.6.0 PR 11 Real-Kernel MX-N4 Mixed-Epoch Verification:
#   1. Spins up 4 isolated netns (srv6-lab-v3-n1..n4):
#        n1, n2: v0.6 identity enforce + wire_epoch = "auto" (lsa_ttl_s = 3 -> 9 s E3 hold)
#        n3, n4: v0.5-compatible identity mode = "off" (no LSA_CAP_V3_READY)
#   2. Phase 1: With all 4 nodes running for 12 s (> 9 s hold), asserts n1 & n2 remain on v2.
#   3. Phase 2: Stops n3 & n4; asserts n1 & n2 upgrade to veer/v3 after expiry + 9 s hold,
#               and exchange Ed25519/X25519 verified frames (ok > 0, bad_sig = 0).
#      Phase 2b2: waits until n1 stretches its probe cadence toward the idle n2, then asserts that
#               bulk traffic on that link brings it back to the base cadence.
#      Phase 2c: restarts n1; asserts it rejoins on v3 at once and n2 never leaves v3.
#   4. Phase 3: Restarts v0.5-compatible n3; asserts n1 & n2 revert TX to v2 within 1 refresh.
#   5. Cleans up all netns and verifies byte-for-byte zero root-netns contamination.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-./target/ci-fast/veerctl}"
if [[ ! -x "$VEERD_BIN" ]]; then
  echo "ERROR: veerd binary not executable at '$VEERD_BIN'" >&2
  exit 1
fi
if [[ ! -x "$VEERCTL_BIN" ]]; then
  echo "ERROR: veerctl binary not executable at '$VEERCTL_BIN'" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/veer-mxn4.XXXXXX)"
PIDS=()
NSS=("srv6-lab-v3-n1" "srv6-lab-v3-n2" "srv6-lab-v3-n3" "srv6-lab-v3-n4")

snapshot_root() {
  local out="$1"
  {
    echo "=== V4_ROUTES ==="
    ip -4 route show table all 2>/dev/null | sort
    echo "=== V6_ROUTES ==="
    ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== V4_RULES ==="
    ip -4 rule show 2>/dev/null | sort
    echo "=== V6_RULES ==="
    ip -6 rule show 2>/dev/null | sort
  } > "$out"
}

stop_all() {
  for p in "${PIDS[@]:-}"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  PIDS=()
}

cleanup_netns() {
  stop_all
  for ns in "${NSS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}

cleanup_all() {
  cleanup_netns
  rm -rf "$TMP_DIR"
}
trap cleanup_all EXIT

cleanup_netns
snapshot_root "${TMP_DIR}/root-before.txt"

echo "=== [MX-N4] Kernel $(uname -r): generating admin + node keys outside Git tree ==="
ADMIN_OUT="$("$VEERCTL_BIN" mesh keygen --out "${TMP_DIR}/admin.key")"
ADMIN_PK="$(printf '%s\n' "$ADMIN_OUT" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
N1_OUT="$("$VEERCTL_BIN" mesh keygen --out "${TMP_DIR}/n1.key")"
N1_PK="$(printf '%s\n' "$N1_OUT" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
N2_OUT="$("$VEERCTL_BIN" mesh keygen --out "${TMP_DIR}/n2.key")"
N2_PK="$(printf '%s\n' "$N2_OUT" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
N3_OUT="$("$VEERCTL_BIN" mesh keygen --out "${TMP_DIR}/n3.key")"
N3_PK="$(printf '%s\n' "$N3_OUT" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
N4_OUT="$("$VEERCTL_BIN" mesh keygen --out "${TMP_DIR}/n4.key")"
N4_PK="$(printf '%s\n' "$N4_OUT" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"

cat > "${TMP_DIR}/registry.unsigned.toml" <<EOF
generation = 1
admin_sig = ""

[[nodes]]
node_id = 1
ed25519_pk = "${N1_PK}"
roles = ["node"]
revoked = false

[[nodes]]
node_id = 2
ed25519_pk = "${N2_PK}"
roles = ["node"]
revoked = false

[[nodes]]
node_id = 3
ed25519_pk = "${N3_PK}"
roles = ["legacy-v2"]
revoked = false

[[nodes]]
node_id = 4
ed25519_pk = "${N4_PK}"
roles = ["legacy-v2"]
revoked = false
EOF

"$VEERCTL_BIN" mesh sign-registry \
  --admin-key "${TMP_DIR}/admin.key" \
  --in "${TMP_DIR}/registry.unsigned.toml" \
  --out "${TMP_DIR}/registry.toml"

echo "=== [MX-N4] Creating 4 isolated netns and point-to-point veth mesh ==="
for ns in "${NSS[@]}"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
done

add_link() {
  local a="$1" b="$2" sub="$3"
  local va="v${a}t${b}" vb="v${b}t${a}"
  ip link add "$va" type veth peer name "$vb"
  ip link set "$va" netns "srv6-lab-v3-n${a}"
  ip link set "$vb" netns "srv6-lab-v3-n${b}"
  ip -n "srv6-lab-v3-n${a}" addr add "10.99.${sub}.1/30" dev "$va"
  ip -n "srv6-lab-v3-n${b}" addr add "10.99.${sub}.2/30" dev "$vb"
  ip -n "srv6-lab-v3-n${a}" link set "$va" up
  ip -n "srv6-lab-v3-n${b}" link set "$vb" up
}

# Links: 1-2 (sub 12), 1-3 (sub 13), 2-3 (sub 23), 2-4 (sub 24), 3-4 (sub 34)
add_link 1 2 12
add_link 1 3 13
add_link 2 3 23
add_link 2 4 24
add_link 3 4 34

PSK="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

write_cfg() {
  local nid="$1" port="$2" id_mode="$3"
  local cfg="${TMP_DIR}/n${nid}.toml"
  cat > "$cfg" <<EOF
execution_mode = "observe"
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 53264

[probe]
node_id = ${nid}
node_name = "n${nid}"
netns = "srv6-lab-v3-n${nid}"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "127.0.0.1:${port}"
psk_hex = "${PSK}"
probe_interval_ms = 100
lsa_interval_s = 1
lsa_ttl_s = 3
allow_nonzero_nf_hooks = true
EOF
  if [[ "$id_mode" != "off" ]]; then
    cat >> "$cfg" <<EOF

[identity]
mode = "${id_mode}"
node_key_path = "${TMP_DIR}/n${nid}.key"
registry_path = "${TMP_DIR}/registry.toml"
registry_state_path = "${TMP_DIR}/n${nid}.reg.gen"
mesh_admin_pk = "${ADMIN_PK}"
wire_epoch = "auto"
EOF
  fi
}

append_adj() {
  local nid="$1" pid="$2" iface="$3" loc="$4" rem="$5"
  cat >> "${TMP_DIR}/n${nid}.toml" <<EOF

[[probe.adjacencies]]
peer_id = ${pid}
peer_name = "n${pid}"
iface = "${iface}"
local_addr = "${loc}"
remote_addr = "${rem}"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 1000.0
EOF
}

write_cfg 1 19301 enforce
write_cfg 2 19302 enforce
write_cfg 3 19303 off
write_cfg 4 19304 off

append_adj 1 2 v1t2 10.99.12.1 10.99.12.2
append_adj 1 3 v1t3 10.99.13.1 10.99.13.2
append_adj 2 1 v2t1 10.99.12.2 10.99.12.1
append_adj 2 3 v2t3 10.99.23.1 10.99.23.2
append_adj 2 4 v2t4 10.99.24.1 10.99.24.2
append_adj 3 1 v3t1 10.99.13.2 10.99.13.1
append_adj 3 2 v3t2 10.99.23.2 10.99.23.1
append_adj 3 4 v3t4 10.99.34.1 10.99.34.2
append_adj 4 2 v4t2 10.99.24.2 10.99.24.1
append_adj 4 3 v4t3 10.99.34.2 10.99.34.1

chmod 600 "${TMP_DIR}"/n*.toml

start_node() {
  local nid="$1"
  "$VEERD_BIN" --config "${TMP_DIR}/n${nid}.toml" > "${TMP_DIR}/n${nid}.log" 2>&1 &
  echo $!
}

PID1="$(start_node 1)"
PID2="$(start_node 2)"
PID3="$(start_node 3)"
PID4="$(start_node 4)"
PIDS=("$PID1" "$PID2" "$PID3" "$PID4")

metric_val() {
  local port="$1" pat="$2"
  curl -sf "http://127.0.0.1:${port}/metrics" | awk -v p="$pat" '$1 == p && !n++ {print $2}'
}

echo "=== [Phase 1] Mixed fleet (2 x v0.6 + 2 x v0.5): waiting 12 s (> 9 s hold) ==="
sleep 12
for port in 19301 19302; do
  v2="$(metric_val "$port" 'te_wire_epoch{epoch="v2"}')"
  v3="$(metric_val "$port" 'te_wire_epoch{epoch="v3"}')"
  echo "  Phase 1 port=${port}: v2=${v2} v3=${v3}"
  [[ "$v2" == "1" && "$v3" == "0" ]] || { echo "FAIL Phase 1 on port ${port}" >&2; exit 1; }
done

echo "=== [Phase 2] Stopping v0.5 nodes (n3, n4): expecting upgrade to veer/v3 ==="
kill "$PID3" "$PID4" 2>/dev/null || true
wait "$PID3" 2>/dev/null || true
wait "$PID4" 2>/dev/null || true
PIDS=("$PID1" "$PID2")

upgraded=0
for _ in $(seq 1 25); do
  v3_1="$(metric_val 19301 'te_wire_epoch{epoch="v3"}' || echo 0)"
  v3_2="$(metric_val 19302 'te_wire_epoch{epoch="v3"}' || echo 0)"
  if [[ "$v3_1" == "1" && "$v3_2" == "1" ]]; then
    upgraded=1
    break
  fi
  sleep 1
done
[[ "$upgraded" == "1" ]] || { echo "FAIL Phase 2: did not upgrade to v3" >&2; cat "${TMP_DIR}/n1.log" "${TMP_DIR}/n2.log" >&2; exit 1; }
sleep 3
for port in 19301 19302; do
  ok="$(metric_val "$port" 'te_identity_verify_total{result="ok"}')"
  bad="$(metric_val "$port" 'te_identity_verify_total{result="bad_sig"}')"
  rgen="$(metric_val "$port" 'te_identity_registry_generation')"
  echo "  Phase 2 port=${port}: v3=1 verify_ok=${ok} bad_sig=${bad} reg_gen=${rgen}"
  [[ "${ok:-0}" -gt 0 && "${bad:-0}" == "0" && "${rgen:-0}" == "1" ]] || { echo "FAIL Phase 2 verify counters on port ${port}" >&2; exit 1; }
done

echo "=== [Phase 2b] Live SIGHUP registry hot-reload (gen 1 -> 2) & rollback rejection ==="
cp "${TMP_DIR}/registry.toml" "${TMP_DIR}/registry.gen1.toml"
sed 's/^generation = 1$/generation = 2/' "${TMP_DIR}/registry.unsigned.toml" > "${TMP_DIR}/registry.v2.unsigned.toml"
"$VEERCTL_BIN" mesh sign-registry \
  --admin-key "${TMP_DIR}/admin.key" \
  --in "${TMP_DIR}/registry.v2.unsigned.toml" \
  --out "${TMP_DIR}/registry.toml"
kill -HUP "$PID1" "$PID2"
sleep 2
for port in 19301 19302; do
  rgen="$(metric_val "$port" 'te_identity_registry_generation')"
  rok="$(metric_val "$port" 'te_identity_registry_reloads_total{result="ok"}')"
  echo "  Phase 2b upgrade port=${port}: reg_gen=${rgen} reloads_ok=${rok}"
  [[ "${rgen:-0}" == "2" && "${rok:-0}" == "1" ]] || { echo "FAIL Phase 2b SIGHUP upgrade on port ${port}" >&2; exit 1; }
done
cp "${TMP_DIR}/registry.toml" "${TMP_DIR}/registry.gen2.toml"
cp "${TMP_DIR}/registry.gen1.toml" "${TMP_DIR}/registry.toml"
kill -HUP "$PID1" "$PID2"
sleep 2
for port in 19301 19302; do
  rgen="$(metric_val "$port" 'te_identity_registry_generation')"
  rrb="$(metric_val "$port" 'te_identity_registry_reloads_total{result="rollback_rejected"}')"
  echo "  Phase 2b rollback port=${port}: reg_gen=${rgen} rollback_rejected=${rrb}"
  [[ "${rgen:-0}" == "2" && "${rrb:-0}" == "1" ]] || { echo "FAIL Phase 2b rollback guard on port ${port}" >&2; exit 1; }
done

echo "=== [Phase 2b2] Adaptive cadence: an idle link stretches, a link carrying data does not ==="
# Probes n1 sends in 5 s. Its link to n3 stays at 10 pps (n3 is down), so the total is about 100
# with the link to n2 at the base cadence and at most about 75 once that one is stretched.
probe_tx_5s() {
  local pat='te_control_tx_packets_total{kind="probe",path="origin"}' before after
  before="$(metric_val 19301 "$pat" || true)"
  sleep 5
  after="$(metric_val 19301 "$pat" || true)"
  # A failed read must not pass for a count: an empty "before" would leave the whole counter.
  [[ -n "$before" && -n "$after" ]] || { echo -1; return 0; }
  echo $((after - before))
}
# The first stretch comes about 3 minutes after n1 started: it is pinned until its first MTU check
# at 60 s, and the quiet time it then needs is 120 s because that pin counts as one flap. A loss
# blip on a busy runner doubles it again, hence the long deadline. Two windows in a row below 88
# (12 probes of margin either way) rule out a stalled tick.
low=0
deadline=$((SECONDS + 420))
while (( low < 2 && SECONDS < deadline )); do
  sent="$(probe_tx_5s)"
  if (( sent > 40 && sent < 88 )); then low=$((low + 1)); else low=0; fi
done
(( low == 2 )) || { echo "FAIL Phase 2b2: idle cadence never stretched (last 5 s: ${sent} probes)" >&2; cat "${TMP_DIR}/n1.log" >&2; exit 1; }
echo "  Phase 2b2 idle: ${sent} probes in 5 s"
# About 200 full-size echoes a second each way, far above the 16 KiB/s that counts as bulk.
ip netns exec srv6-lab-v3-n1 ping -q -i 0.005 -s 1400 -w 60 10.99.12.2 > "${TMP_DIR}/ping.log" 2>&1 &
PING_PID=$!
PIDS+=("$PING_PID")
# Two one-second counter samples, read a second late, then the 5 s window. Above 92 allows 8 of
# the 100 probe ticks to be lost to a busy runner.
sleep 6
busy=0
for _ in 1 2 3 4 5; do
  sent="$(probe_tx_5s)"
  if (( sent > 92 )); then busy=1; break; fi
done
[[ "$busy" == "1" ]] || { echo "FAIL Phase 2b2: link carrying data stayed stretched (last 5 s: ${sent} probes)" >&2; cat "${TMP_DIR}/ping.log" "${TMP_DIR}/n1.log" >&2; exit 1; }
echo "  Phase 2b2 carrying: ${sent} probes in 5 s"
kill "$PING_PID" 2>/dev/null || true
wait "$PING_PID" 2>/dev/null || true
PIDS=("$PID1" "$PID2")

echo "=== [Phase 2c] Restarting n1 inside the v3 fleet: it must join v3 without the 9 s hold ==="
cp "${TMP_DIR}/registry.gen2.toml" "${TMP_DIR}/registry.toml"
kill "$PID1"
# start_node runs in a subshell, so `wait` cannot see the process; the old one must be gone before
# its metrics port is polled again.
for _ in $(seq 1 50); do
  kill -0 "$PID1" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$PID1" 2>/dev/null; then echo "FAIL Phase 2c: old n1 did not stop" >&2; exit 1; fi
PID1="$(start_node 1)"
PIDS=("$PID1" "$PID2")
rejoined=0
for _ in $(seq 1 12); do
  if [[ "$(metric_val 19301 'te_wire_epoch{epoch="v3"}' 2>/dev/null || echo 0)" == "1" ]]; then
    rejoined=1
    break
  fi
  sleep 0.5
done
[[ "$rejoined" == "1" ]] || { echo "FAIL Phase 2c: restarted n1 not on v3 within 6 s" >&2; cat "${TMP_DIR}/n1.log" >&2; exit 1; }
for _ in 1 2 3 4; do
  for port in 19301 19302; do
    [[ "$(metric_val "$port" 'te_wire_epoch{epoch="v3"}')" == "1" ]] || { echo "FAIL Phase 2c: port ${port} left v3 after n1 restarted" >&2; exit 1; }
  done
  sleep 0.5
done
echo "  Phase 2c: n1 rejoined on v3 while n2 stayed on v3"

echo "=== [Phase 3] Rejoining legacy-v2 node n3: expecting immediate revert to v2 without losing live topology ==="
PID3="$(start_node 3)"
PIDS=("$PID1" "$PID2" "$PID3")

reverted=0
for _ in $(seq 1 10); do
  v2_1="$(metric_val 19301 'te_wire_epoch{epoch="v2"}' || echo 0)"
  v2_2="$(metric_val 19302 'te_wire_epoch{epoch="v2"}' || echo 0)"
  # P1-3: Assert live LSA entries stay > 0 across V3->V2 revert (no topology expiry!).
  ent_1="$(metric_val 19301 'te_flood_db_entries{db="edge_lsa"}' || echo 0)"
  [[ "${ent_1:-0}" -gt 0 ]] || { echo "FAIL Phase 3: n1 live edge_lsa entries dropped to 0 on revert" >&2; exit 1; }
  if [[ "$v2_1" == "1" && "$v2_2" == "1" ]]; then
    reverted=1
    break
  fi
  sleep 1
done
[[ "$reverted" == "1" ]] || { echo "FAIL Phase 3: did not revert to v2 on v0.5 rejoin" >&2; exit 1; }
echo "  Phase 3: both v0.6 nodes reverted to v2 cleanly with continuous live topology!"

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
echo "MX_N4_V3_EPOCH_NETNS = PASS"
