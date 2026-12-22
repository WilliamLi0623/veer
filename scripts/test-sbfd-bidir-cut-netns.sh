#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# v0.7.0 PR 3b Real-Kernel S-BFD Bidirectional Cut & Return-Path Disjointness T2 Suite:
#   Topology: 4 isolated netns (srv6-lab-sbfd-{a,b,c,d}), A-B direct + A-C-B + A-D-B.
#   Fault:    netem loss 100% on BOTH ends of A-B (keeps carrier UP so RTMGRP_LINK does NOT fire).
#   Cases:
#     S1: Reciprocal Color 30 (20/200 ms) bidirectional cut -> S-BFD failover_total=1, both_slots_dead=0, fast outage.
#     S3: Discriminator (backup slot reset right before cut via fault-inject):
#         - S3-red (VEER_FI_SBFD_LEGACY_REPLY=1): proves legacy reflector fails to arm backup under bidir cut (failover=0).
#         - S3-green (PR 3b multi-path + R2 late-arm + R3 fast re-arm): failover_total=1, both_slots_dead=0.
#     S4: Asymmetric where B's backup slot IS the direct link -> B's primary-table reply survives cut, A fails over via S-BFD.
#     S5: One-sided Color 30 (only A has policy) -> B multi_replies=0, zero replay_drops.
#     S7: Deleted B backup probe table -> A backup stays UP via SB1 legacy copy, zero replay_drops.
#     S8: Primary of A dies while its backup is already dead -> the S-BFD worker thread stays below 20% of one CPU.
#     S6 (optional when VEERD_V06_BIN is set): mixed v0.7.0 headend <-> v0.6.0 reflector zero replay/stale drops.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERD_FI_BIN="${VEERD_FI_BIN:-./target-fi/ci-fast/veerd}"
AB_PROBE_BIN="${AB_PROBE_BIN:-./target/ci-fast/veer-ab-probe}"
VEERD_V06_BIN="${VEERD_V06_BIN:-}"
REQUIRE_FI="${REQUIRE_FI:-0}"

for b in "$VEERD_BIN" "$AB_PROBE_BIN"; do
  if [[ ! -x "$b" ]]; then
    echo "ERROR: executable not found at '$b'" >&2
    exit 1
  fi
done
if [[ "$REQUIRE_FI" == "1" && ! -x "$VEERD_FI_BIN" ]]; then
  echo "ERROR: REQUIRE_FI=1 set but fault-inject binary missing at '$VEERD_FI_BIN'" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/veer-sbfd-t2.XXXXXX)"
PIDS=()
NSS=("srv6-lab-sbfd-a" "srv6-lab-sbfd-b" "srv6-lab-sbfd-c" "srv6-lab-sbfd-d")
PSK="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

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

stop_daemons() {
  for p in "${PIDS[@]:-}"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  PIDS=()
}

cleanup_netns() {
  stop_daemons
  for ns in "${NSS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}

cleanup_all() {
  cleanup_netns
  rm -rf "$TMP_DIR"
}
trap cleanup_all EXIT

modprobe vrf 2>/dev/null || true
cleanup_netns
snapshot_root "${TMP_DIR}/root-before.txt"

metric_val() {
  local port="$1" pat="$2"
  curl -sf --max-time 2 "http://127.0.0.1:${port}/metrics" | awk -v p="$pat" '$1 == p && !n++ {print $2}'
}

wait_sbfd_both_up() {
  local port="$1" label="$2"
  for _ in $(seq 1 40); do
    local pu bu
    pu="$(metric_val "$port" 'te_sbfd_primary_up{policy="c30"}' || echo 0)"
    bu="$(metric_val "$port" 'te_sbfd_backup_up{policy="c30"}' || echo 0)"
    if [[ "$pu" == "1" && "$bu" == "1" ]]; then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL: S-BFD did not arm both slots on ${label} (port ${port})" >&2
  curl -sf "http://127.0.0.1:${port}/metrics" | grep -E '^te_sbfd_' >&2 || true
  return 1
}

build_topology() {
  local d_ab="$1" d_ba="$2" d_ac="$3" d_ca="$4" d_cb="$5" d_bc="$6" d_ad="$7" d_da="$8" d_db="$9" d_bd="${10}"
  cleanup_netns
  local ids=(1 2 3 4)
  for idx in 0 1 2 3; do
    local ns="${NSS[$idx]}"
    local id="${ids[$idx]}"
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
    ip -n "$ns" link add vrf-c10 type vrf table 1030
    ip -n "$ns" link set vrf-c10 up
    ip netns exec "$ns" sysctl -q -w net.vrf.strict_mode=1
    ip -n "$ns" route replace unreachable default metric 4278198272 table 1030
    ip -n "$ns" -6 route replace "fd7e:7e00:${id}::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
    ip -n "$ns" addr add "fd7e:7e00:${id}::1/128" dev sr0
    ip -n "$ns" sr tunsrc set "fd7e:7e00:${id}::1"
    ip -n "$ns" -6 route replace "fd7e:7e00:${id}:d010::/64" encap seg6local action End.DT4 vrftable 1030 dev vrf-c10
    ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
    ip -n "$ns" link add svc30 type dummy
    ip -n "$ns" link set svc30 master vrf-c10 up
    ip -n "$ns" addr add "10.99.${id}.1/24" dev svc30
  done

  add_link() {
    local na="$1" nb="$2" ida="$3" idb="$4" va="$5" vb="$6" sub="$7" da="$8" db="$9"
    ip link add "$va" type veth peer name "$vb"
    ip link set "$va" netns "$na"
    ip link set "$vb" netns "$nb"
    ip -n "$na" addr add "10.98.${sub}.1/30" dev "$va"
    ip -n "$nb" addr add "10.98.${sub}.2/30" dev "$vb"
    ip -n "$na" -6 addr add "fd7e:98:${sub}::1/64" nodad dev "$va"
    ip -n "$nb" -6 addr add "fd7e:98:${sub}::2/64" nodad dev "$vb"
    ip -n "$na" link set "$va" mtu 1500 up
    ip -n "$nb" link set "$vb" mtu 1500 up
    ip netns exec "$na" sysctl -q -w "net.ipv6.conf.${va}.seg6_enabled=1"
    ip netns exec "$nb" sysctl -q -w "net.ipv6.conf.${vb}.seg6_enabled=1"
    ip -n "$na" -6 route replace "fd7e:7e00:${idb}::/48" via "fd7e:98:${sub}::2" dev "$va" metric 1024 proto 4
    ip -n "$nb" -6 route replace "fd7e:7e00:${ida}::/48" via "fd7e:98:${sub}::1" dev "$vb" metric 1024 proto 4
    tc -n "$na" qdisc replace dev "$va" root netem delay "${da}ms"
    tc -n "$nb" qdisc replace dev "$vb" root netem delay "${db}ms"
  }

  add_link "${NSS[0]}" "${NSS[1]}" 1 2 vab vba 12 "$d_ab" "$d_ba"
  add_link "${NSS[0]}" "${NSS[2]}" 1 3 vac vca 13 "$d_ac" "$d_ca"
  add_link "${NSS[2]}" "${NSS[1]}" 3 2 vcb vbc 23 "$d_cb" "$d_bc"
  add_link "${NSS[0]}" "${NSS[3]}" 1 4 vad vda 14 "$d_ad" "$d_da"
  add_link "${NSS[3]}" "${NSS[1]}" 4 2 vdb vbd 24 "$d_db" "$d_bd"
}

write_node_cfg() {
  local nid="$1" name="$2" ns="$3" port="$4" iv_ms="$5" to_ms="$6" has_c30="$7" dst_nid="$8"
  local cfg="${TMP_DIR}/n${nid}.toml"
  cat > "$cfg" <<EOF
execution_mode = "apply"
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 53264
manage_fwmark_rules = true
manage_locator_routes = false
fast_probe_port = 52020
fast_probe_interval_ms = ${iv_ms}
fast_probe_timeout_ms = ${to_ms}
fast_probe_reflector_ip = "10.99.${nid}.1"

[probe]
node_id = ${nid}
node_name = "${name}"
netns = "${ns}"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "127.0.0.1:${port}"
psk_hex = "${PSK}"
probe_interval_ms = 200
lsa_interval_s = 1
lsa_ttl_s = 5
allow_nonzero_nf_hooks = true
EOF
  if [[ "$has_c30" == "1" ]]; then
    cat >> "$cfg" <<EOF

[[policies]]
name = "c30"
endpoint = ${dst_nid}
color = 30
objective = "disjoint-pair"
dst_prefix = "10.99.${dst_nid}.0/24"
table_id = 1030
primary_probe_table = 1031
backup_probe_table = 1032
fast_probe_src = "10.99.${nid}.1"
fast_probe_dst = "10.99.${dst_nid}.1"
EOF
  fi
}

append_adj() {
  local nid="$1" pid="$2" pname="$3" iface="$4" loc="$5" rem="$6"
  cat >> "${TMP_DIR}/n${nid}.toml" <<EOF

[[probe.adjacencies]]
peer_id = ${pid}
peer_name = "${pname}"
iface = "${iface}"
local_addr = "${loc}"
remote_addr = "${rem}"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 1000.0
EOF
}

write_all_cfgs() {
  local iv_ms="$1" to_ms="$2" b_has_c30="$3"
  write_node_cfg 1 "node-a" "${NSS[0]}" 19401 "$iv_ms" "$to_ms" 1 2
  write_node_cfg 2 "node-b" "${NSS[1]}" 19402 "$iv_ms" "$to_ms" "$b_has_c30" 1
  write_node_cfg 3 "node-c" "${NSS[2]}" 19403 "$iv_ms" "$to_ms" 0 0
  write_node_cfg 4 "node-d" "${NSS[3]}" 19404 "$iv_ms" "$to_ms" 0 0

  append_adj 1 2 "node-b" vab 10.98.12.1 10.98.12.2
  append_adj 1 3 "node-c" vac 10.98.13.1 10.98.13.2
  append_adj 1 4 "node-d" vad 10.98.14.1 10.98.14.2
  append_adj 2 1 "node-a" vba 10.98.12.2 10.98.12.1
  append_adj 2 3 "node-c" vbc 10.98.23.2 10.98.23.1
  append_adj 2 4 "node-d" vbd 10.98.24.2 10.98.24.1
  append_adj 3 1 "node-a" vca 10.98.13.2 10.98.13.1
  append_adj 3 2 "node-b" vcb 10.98.23.1 10.98.23.2
  append_adj 4 1 "node-a" vda 10.98.14.2 10.98.14.1
  append_adj 4 2 "node-b" vdb 10.98.24.1 10.98.24.2
  chmod 600 "${TMP_DIR}"/n*.toml
}

start_all() {
  local bin_a="$1" bin_b="$2" env_a="$3" env_b="$4"
  env ${env_a} "$bin_a" --config "${TMP_DIR}/n1.toml" > "${TMP_DIR}/n1.log" 2>&1 &
  PIDS+=("$!")
  env ${env_b} "$bin_b" --config "${TMP_DIR}/n2.toml" > "${TMP_DIR}/n2.log" 2>&1 &
  PIDS+=("$!")
  "$VEERD_BIN" --config "${TMP_DIR}/n3.toml" > "${TMP_DIR}/n3.log" 2>&1 &
  PIDS+=("$!")
  "$VEERD_BIN" --config "${TMP_DIR}/n4.toml" > "${TMP_DIR}/n4.log" 2>&1 &
  PIDS+=("$!")
}

measure_bidir_cut_outage_ms() {
  local tag="$1" d_ab="$2" d_ba="$3" pre_cut_hook="${4:-}" post_cut_hook="${5:-}"
  local recv_csv="${TMP_DIR}/${tag}_recv.csv"
  local sent_csv="${TMP_DIR}/${tag}_sent.csv"
  ip netns exec "${NSS[1]}" ip vrf exec vrf-c10 \
    "$AB_PROBE_BIN" recv --bind 10.99.2.1:52099 --out "$recv_csv" --duration-s 5 \
    > "${TMP_DIR}/ab-srv.log" 2>&1 &
  local spid=$!
  sleep 0.2
  ip netns exec "${NSS[0]}" ip vrf exec vrf-c10 \
    "$AB_PROBE_BIN" send --bind 10.99.1.1:0 --target 10.99.2.1:52099 \
    --pps 200 --duration-s 4 --sent-out "$sent_csv" --dir-tag 1 \
    > "${TMP_DIR}/ab-cli.log" 2>&1 &
  local cpid=$!
  sleep 0.8
  if [[ -n "$pre_cut_hook" ]]; then
    eval "$pre_cut_hook"
  fi
  # Bidirectional blackhole on A-B while keeping carrier UP (no RTMGRP_LINK!)
  tc -n "${NSS[0]}" qdisc replace dev vab root netem delay "${d_ab}ms" loss 100%
  tc -n "${NSS[1]}" qdisc replace dev vba root netem delay "${d_ba}ms" loss 100%
  if [[ -n "$post_cut_hook" ]]; then
    eval "$post_cut_hook"
  fi
  wait "$cpid" || true
  sleep 0.3
  kill -TERM "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
  python3 - "$sent_csv" "$recv_csv" <<'PY'
import csv, sys
sent_rows = list(csv.DictReader(open(sys.argv[1])))
recv_seqs = {int(r["seq"]) for r in csv.DictReader(open(sys.argv[2]))}
max_run = 0
cur = 0
rx_after = 0
saw_loss = False
for r in sent_rows:
    seq = int(r["seq"])
    if seq in recv_seqs:
        if saw_loss:
            rx_after += 1
        cur = 0
    else:
        saw_loss = True
        cur += 1
        if cur > max_run:
            max_run = cur
print(f"{max_run * 5} {rx_after} {len(sent_rows)}")
PY
}

echo "=== [S1] Reciprocal Color 30 (20/200 ms) bidirectional A-B cut ==="
build_topology 30 30 25 25 25 25 35 35 35 35
write_all_cfgs 20 200 1
start_all "$VEERD_BIN" "$VEERD_BIN" "" ""
wait_sbfd_both_up 19401 "S1-A"
wait_sbfd_both_up 19402 "S1-B"
sleep 1
mr_b="$(metric_val 19402 'te_sbfd_reflector_multi_replies_total')"
echo "  S1 pre-cut B multi_replies=${mr_b}"
[[ "${mr_b:-0}" -gt 0 ]] || { echo "FAIL S1: expected multi_replies > 0 on B" >&2; exit 1; }
read -r s1_outage s1_after s1_total < <(measure_bidir_cut_outage_ms "s1" 30 30)
sleep 0.5
fo_a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
fo_b="$(metric_val 19402 'te_sbfd_failover_total{policy="c30"}')"
bd_a="$(metric_val 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')"
bd_b="$(metric_val 19402 'te_sbfd_both_slots_dead_total{policy="c30"}')"
rep_a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
leg_bk_a="$(metric_val 19401 'te_sbfd_reply_first_leg_total{leg="backup"}')"
echo "  S1 result: outage=${s1_outage}ms rx_after=${s1_after}/${s1_total} fo_a=${fo_a} fo_b=${fo_b} both_dead=${bd_a}/${bd_b} replay_a=${rep_a} leg_bk_a=${leg_bk_a}"
[[ "${fo_a:-0}" == "1" && "${fo_b:-0}" == "1" ]] || { echo "FAIL S1: failover_total != 1 (${fo_a}/${fo_b})" >&2; exit 1; }
[[ "${bd_a:-0}" == "0" && "${bd_b:-0}" == "0" ]] || { echo "FAIL S1: both_slots_dead != 0 (${bd_a}/${bd_b})" >&2; exit 1; }
[[ "${rep_a:-0}" == "0" ]] || { echo "FAIL S1: replay_drops != 0 (${rep_a})" >&2; exit 1; }
[[ "${s1_after:-0}" -gt 50 && "${s1_outage:-9999}" -le 350 ]] || { echo "FAIL S1: outage=${s1_outage}ms (> 350ms) or no recovery" >&2; exit 1; }

echo "=== [S2] Reciprocal Color 30 (30/240 ms WAN timing) bidirectional A-B cut ==="
build_topology 40 40 30 30 30 30 40 40 40 40
write_all_cfgs 30 240 1
start_all "$VEERD_BIN" "$VEERD_BIN" "" ""
wait_sbfd_both_up 19401 "S2-A"
wait_sbfd_both_up 19402 "S2-B"
sleep 1
read -r s2_outage s2_after _ < <(measure_bidir_cut_outage_ms "s2" 40 40)
sleep 0.5
fo_s2a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
fo_s2b="$(metric_val 19402 'te_sbfd_failover_total{policy="c30"}')"
bd_s2a="$(metric_val 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')"
rep_s2a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
echo "  S2 result: outage=${s2_outage}ms fo=${fo_s2a}/${fo_s2b} both_dead=${bd_s2a} replay_a=${rep_s2a} rx_after=${s2_after}"
[[ "${fo_s2a:-0}" == "1" && "${fo_s2b:-0}" == "1" && "${bd_s2a:-0}" == "0" && "${rep_s2a:-0}" == "0" && "${s2_outage:-9999}" -le 360 ]] || {
  echo "FAIL S2: fo=${fo_s2a}/${fo_s2b} bd=${bd_s2a} rep=${rep_s2a} outage=${s2_outage}ms" >&2
  exit 1
}

if [[ -x "$VEERD_FI_BIN" ]]; then
  echo "=== [S3-red] Discriminator: backup reset 50ms before cut under LEGACY v0.6.0 S-BFD mode ==="
  build_topology 30 30 25 25 25 25 35 35 35 35
  write_all_cfgs 20 200 1
  RESET_A="${TMP_DIR}/reset_bk_a.trig"
  RESET_B="${TMP_DIR}/reset_bk_b.trig"
  rm -f "$RESET_A" "$RESET_B"
  start_all "$VEERD_FI_BIN" "$VEERD_FI_BIN" \
    "VEER_FI_SBFD_RESET_BACKUP_FILE=${RESET_A} VEER_FI_SBFD_LEGACY_MODE=1" \
    "VEER_FI_SBFD_RESET_BACKUP_FILE=${RESET_B} VEER_FI_SBFD_LEGACY_MODE=1"
  wait_sbfd_both_up 19401 "S3-red-A"
  wait_sbfd_both_up 19402 "S3-red-B"
  sleep 0.5
  read -r s3r_outage s3r_after _ < <(measure_bidir_cut_outage_ms "s3red" 30 30 "touch '${RESET_A}' '${RESET_B}'; sleep 0.05")
  fo_s3r_a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
  fo_s3r_b="$(metric_val 19402 'te_sbfd_failover_total{policy="c30"}')"
  echo "  S3-red (expected legacy failure): outage=${s3r_outage}ms fo_a=${fo_s3r_a} fo_b=${fo_s3r_b} rx_after=${s3r_after}"
  [[ "${fo_s3r_a:-0}" == "0" && "${fo_s3r_b:-0}" == "0" ]] || {
    echo "FAIL S3-red: legacy mode unexpectedly triggered S-BFD failover (${fo_s3r_a}/${fo_s3r_b})" >&2
    exit 1
  }

  echo "=== [S3-green] Discriminator: identical backup reset 50ms before cut under PR 3b multi-path + R2/R3 ==="
  build_topology 30 30 25 25 25 25 35 35 35 35
  write_all_cfgs 20 200 1
  rm -f "$RESET_A" "$RESET_B"
  start_all "$VEERD_FI_BIN" "$VEERD_FI_BIN" \
    "VEER_FI_SBFD_RESET_BACKUP_FILE=${RESET_A}" \
    "VEER_FI_SBFD_RESET_BACKUP_FILE=${RESET_B}"
  wait_sbfd_both_up 19401 "S3-green-A"
  wait_sbfd_both_up 19402 "S3-green-B"
  sleep 0.5
  read -r s3g_outage s3g_after _ < <(measure_bidir_cut_outage_ms "s3green" 30 30 "touch '${RESET_A}' '${RESET_B}'; sleep 0.05")
  sleep 0.5
  fo_s3g_a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
  fo_s3g_b="$(metric_val 19402 'te_sbfd_failover_total{policy="c30"}')"
  la_s3g_a="$(metric_val 19401 'te_sbfd_late_arm_failovers_total')"
  bd_s3g_a="$(metric_val 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')"
  rep_s3g_a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
  echo "  S3-green (PR 3b fixed): outage=${s3g_outage}ms fo_a=${fo_s3g_a} fo_b=${fo_s3g_b} late_arm_a=${la_s3g_a} both_dead=${bd_s3g_a} replay_a=${rep_s3g_a} rx_after=${s3g_after}"
  [[ "${fo_s3g_a:-0}" == "1" && "${fo_s3g_b:-0}" == "1" && "${bd_s3g_a:-0}" == "0" && "${rep_s3g_a:-0}" == "0" && "${s3g_outage:-9999}" -le 500 ]] || {
    echo "FAIL S3-green: fo=${fo_s3g_a}/${fo_s3g_b} bd=${bd_s3g_a} rep=${rep_s3g_a} outage=${s3g_outage}ms" >&2
    exit 1
  }

  echo "=== [S3b-late-arm] Real-kernel R2 check: backup reset 140ms after cut -> late_arm_a >= 1 ==="
  build_topology 30 30 25 25 25 25 35 35 35 35
  write_all_cfgs 20 200 1
  rm -f "$RESET_A"
  start_all "$VEERD_FI_BIN" "$VEERD_BIN" \
    "VEER_FI_SBFD_RESET_BACKUP_FILE=${RESET_A}" \
    ""
  wait_sbfd_both_up 19401 "S3b-A"
  wait_sbfd_both_up 19402 "S3b-B"
  sleep 0.5
  read -r s3b_outage s3b_after _ < <(measure_bidir_cut_outage_ms "s3b" 30 30 "" "sleep 0.14; touch '${RESET_A}'")
  sleep 0.5
  fo_s3b_a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
  la_s3b_a="$(metric_val 19401 'te_sbfd_late_arm_failovers_total')"
  bd_s3b_a="$(metric_val 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')"
  rep_s3b_a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
  echo "  S3b result: outage=${s3b_outage}ms fo_a=${fo_s3b_a} late_arm_a=${la_s3b_a} both_dead=${bd_s3b_a} replay_a=${rep_s3b_a} rx_after=${s3b_after}"
  [[ "${fo_s3b_a:-0}" == "1" && "${la_s3b_a:-0}" -ge 1 && "${bd_s3b_a:-0}" == "0" && "${rep_s3b_a:-0}" == "0" && "${s3b_outage:-9999}" -le 550 ]] || {
    echo "FAIL S3b-late-arm: fo=${fo_s3b_a} late_arm=${la_s3b_a} bd=${bd_s3b_a} rep=${rep_s3b_a} outage=${s3b_outage}ms" >&2
    exit 1
  }
fi

echo "=== [S4] Asymmetric: B's backup slot IS the direct link (B primary=[2,3,1]=40ms, backup=[2,1]=55ms) ==="
# A->B=25ms (primary), A->C->B=20+20=40ms (backup); B->C->A=20+20=40ms (primary), B->A=55ms (backup = direct!)
build_topology 25 55 20 20 20 20 40 40 40 40
write_all_cfgs 20 200 1
start_all "$VEERD_BIN" "$VEERD_BIN" "" ""
wait_sbfd_both_up 19401 "S4-A"
wait_sbfd_both_up 19402 "S4-B"
sleep 1
read -r s4_outage s4_after _ < <(measure_bidir_cut_outage_ms "s4" 25 55)
sleep 0.5
fo_s4a="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
bd_s4a="$(metric_val 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')"
rep_s4a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
echo "  S4 result: outage=${s4_outage}ms fo_a=${fo_s4a} both_dead_a=${bd_s4a} replay_a=${rep_s4a} rx_after=${s4_after}"
[[ "${fo_s4a:-0}" == "1" && "${bd_s4a:-0}" == "0" && "${rep_s4a:-0}" == "0" && "${s4_outage:-9999}" -le 350 ]] || {
  echo "FAIL S4: fo=${fo_s4a} bd=${bd_s4a} rep=${rep_s4a} outage=${s4_outage}ms" >&2
  exit 1
}

echo "=== [S5] One-sided Color 30 (only A has policy; B has reflector + static return route) ==="
build_topology 30 30 25 25 25 25 35 35 35 35
write_all_cfgs 20 200 0
ip -n "${NSS[1]}" route replace 10.99.1.0/24 encap seg6 mode encap.red segs fd7e:7e00:1:d010:: dev sr0 table 1030
start_all "$VEERD_BIN" "$VEERD_BIN" "" ""
wait_sbfd_both_up 19401 "S5-A"
sleep 1
mr_s5b="$(metric_val 19402 'te_sbfd_reflector_multi_replies_total')"
rep_s5a="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
echo "  S5 result: B multi_replies=${mr_s5b} A replay_drops=${rep_s5a}"
[[ "${mr_s5b:-1}" == "0" && "${rep_s5a:-1}" == "0" ]] || { echo "FAIL S5" >&2; exit 1; }

echo "=== [S7] Deleted BOTH B marked probe tables (1031+1032) -> A backup stays UP solely via SB1 legacy copy ==="
build_topology 30 30 25 25 25 25 35 35 35 35
write_all_cfgs 20 200 1
start_all "$VEERD_BIN" "$VEERD_BIN" "" ""
wait_sbfd_both_up 19401 "S7-A"
wait_sbfd_both_up 19402 "S7-B"
ip -n "${NSS[1]}" route flush table 1031
ip -n "${NSS[1]}" route flush table 1032
sleep 1.5
bu_s7="$(metric_val 19401 'te_sbfd_backup_up{policy="c30"}')"
rep_s7="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
echo "  S7 result: A backup_up=${bu_s7} replay_drops=${rep_s7}"
[[ "${bu_s7:-0}" == "1" && "${rep_s7:-1}" == "0" ]] || { echo "FAIL S7" >&2; exit 1; }

# CPU time (utime + stime, 10 ms ticks) of the S-BFD worker thread of node A.
sbfd_cpu_ticks() {
  local t
  for t in /proc/"${PIDS[0]}"/task/*; do
    if [[ "$(cat "$t/comm")" == "veer-sbfd" ]]; then
      awk '{print $14 + $15}' "$t/stat"
      return 0
    fi
  done
  return 1
}

# Kills A's backup and then its primary with black-holed SIDs, which adjacency probes do not notice.
# The order matters: with a live backup A would fail over and have no deadline left to wait for.
# Sets S8_TICKS to the worker's CPU use over 4 s.
run_s8() { # <label> <veerd for A> <env for A>
  local n cpu0 cpu1 bu pu
  build_topology 30 30 25 25 25 25 35 35 35 35
  write_all_cfgs 20 200 1
  start_all "$2" "$VEERD_BIN" "$3" ""
  wait_sbfd_both_up 19401 "$1-A"
  for n in 3 4; do
    ip -n "${NSS[$((n - 1))]}" -6 route del "fd7e:7e00:${n}::/48" dev sr0
    ip -n "${NSS[$((n - 1))]}" -6 route add blackhole "fd7e:7e00:${n}::/48"
  done
  for _ in $(seq 1 30); do
    bu="$(metric_val 19401 'te_sbfd_backup_up{policy="c30"}')"
    [[ "$bu" == "0" ]] && break
    sleep 0.2
  done
  pu="$(metric_val 19401 'te_sbfd_primary_up{policy="c30"}')"
  [[ "$bu" == "0" && "$pu" == "1" ]] || { echo "FAIL $1: expected only the backup down (primary_up=${pu} backup_up=${bu})" >&2; exit 1; }
  ip -n "${NSS[1]}" -6 route del "fd7e:7e00:2:d010::/64" dev vrf-c10
  ip -n "${NSS[1]}" -6 route add blackhole "fd7e:7e00:2:d010::/64"
  sleep 2
  cpu0="$(sbfd_cpu_ticks)" || { echo "FAIL $1: veer-sbfd thread not found" >&2; exit 1; }
  sleep 4
  cpu1="$(sbfd_cpu_ticks)"
  S8_TICKS=$((cpu1 - cpu0))
  pu="$(metric_val 19401 'te_sbfd_primary_up{policy="c30"}')"
  fo="$(metric_val 19401 'te_sbfd_failover_total{policy="c30"}')"
  echo "  $1 result: worker used ${S8_TICKS} of 400 CPU ticks in 4 s, primary_up=${pu} failovers=${fo}"
  [[ "$pu" == "0" && "$fo" == "0" ]] || { echo "FAIL $1: precondition not met (primary dead, no failover)" >&2; exit 1; }
}

if [[ -x "$VEERD_FI_BIN" ]]; then
  echo "=== [S8-red] Discriminator: without the deadline latch the S-BFD worker busy-polls ==="
  run_s8 "S8-red" "$VEERD_FI_BIN" "VEER_FI_SBFD_NO_LATCH=1"
  (( S8_TICKS >= 200 )) || { echo "FAIL S8-red: the scenario does not provoke the busy poll" >&2; exit 1; }
fi
echo "=== [S8] Primary dies after the backup: the S-BFD worker must stay on its probe tick ==="
run_s8 "S8" "$VEERD_BIN" ""
(( S8_TICKS <= 80 )) || { echo "FAIL S8: S-BFD worker busy-polls with both paths dead" >&2; exit 1; }

if [[ -n "$VEERD_V06_BIN" && -x "$VEERD_V06_BIN" ]]; then
  echo "=== [S6] Mixed v0.7.0 headend <-> v0.6.0 reflector ==="
  build_topology 30 30 25 25 25 25 35 35 35 35
  write_all_cfgs 20 200 1
  start_all "$VEERD_BIN" "$VEERD_V06_BIN" "" ""
  wait_sbfd_both_up 19401 "S6-A"
  wait_sbfd_both_up 19402 "S6-B"
  sleep 1
  rep_a6="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
  stl_a6="$(metric_val 19401 'te_sbfd_stale_drops_total{policy="c30"}')"
  rep_b6="$(metric_val 19402 'te_sbfd_replay_drops_total{policy="c30"}')"
  stl_b6="$(metric_val 19402 'te_sbfd_stale_drops_total{policy="c30"}')"
  echo "  S6 result: A rep=${rep_a6}/stl=${stl_a6} B rep=${rep_b6}/stl=${stl_b6}"
  [[ "${rep_a6:-1}" == "0" && "${stl_a6:-1}" == "0" && "${rep_b6:-1}" == "0" && "${stl_b6:-1}" == "0" ]] || {
    echo "FAIL S6" >&2
    exit 1
  }
fi

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
echo "SBFD_BIDIR_CUT_NETNS = PASS"
