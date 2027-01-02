#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# v0.7.0 PR 3b Real-Kernel S-BFD Bidirectional Cut & Return-Path Disjointness T2 Suite:
#   Topology: 4 isolated netns (srv6-lab-sbfd-{a,b,c,d}), A-B direct + A-C-B + A-D-B.
#   Fault:    netem loss 100% on BOTH ends of A-B (keeps carrier UP so RTMGRP_LINK does NOT fire).
#   Cases:
#     S1: Reciprocal Color 30 (20/200 ms) bidirectional cut -> S-BFD failover_total=1, both_slots_dead=0, outage <= 350 ms.
#     S3: Discriminator (backup slot reset right before cut via fault-inject):
#         - S3-red (VEER_FI_SBFD_LEGACY_REPLY=1): proves legacy reflector fails to arm backup under bidir cut (failover=0).
#         - S3-green (PR 3b multi-path + R2 late-arm + R3 fast re-arm): failover_total=1, both_slots_dead=0.
#     S4: Asymmetric where B's backup slot IS the direct link -> B's primary-table reply survives cut, A fails over via S-BFD.
#     S5: One-sided Color 30 (only A has policy) -> B multi_replies=0, zero replay_drops.
#     S7: Deleted B backup probe table -> A backup stays UP via SB1 legacy copy, zero replay_drops.
#     S8: Primary of A dies while its backup is already dead -> the S-BFD worker thread stays below 20% of one CPU.
#     S6 (optional when VEERD_V06_BIN is set): mixed v0.7.0 headend <-> v0.6.0 reflector zero replay/stale drops.
#     S9..S16: reproductions of three P1 defects (failed-path memory, never-armed primary, restart).
#     S9i: S9 with offload_compute_thread = false. S17: a remembered active path goes gray again.
#     S18, S19: false failovers of a healthy primary (v0.7.0 has them too).
#       S18: both slots go silent together and recover with slot 1's reply first.
#       S19: A's egress drops while slot-1 replies are still on their way.
#     S20: the primary passes only one S-BFD probe in 12, for good. Such a path must be left.
#     N10: the peer's veerd is stopped and continued.
#     N1..N9, N1b, G1, G1b, G2: guards that must never fail over wrongly.
#     *-red (need VEERD_FI_BIN): the case's assertion must break when the guard it covers is removed.
#     *-v07 (need VEERD_V07_BIN): B runs the v0.7.0 release.
#     *-v081 (need VEERD_V081_BIN): B runs the v0.8.1 release.
#   SBFD_CASES selects what runs: all (default), base (S1..S8, *-v081), repro (S*) or guards
#   (N*, G*, *-v07).
#   A case whose binary is missing prints SKIP and is counted in the summary. REQUIRE_FI, REQUIRE_V06,
#   REQUIRE_V07 or REQUIRE_V081 = 1 turns that skip into a failure; CI sets them for what it provides.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERD_FI_BIN="${VEERD_FI_BIN:-./target-fi/ci-fast/veerd}"
AB_PROBE_BIN="${AB_PROBE_BIN:-./target/ci-fast/veer-ab-probe}"
VEERD_V06_BIN="${VEERD_V06_BIN:-}"
VEERD_V07_BIN="${VEERD_V07_BIN:-}"
VEERD_V081_BIN="${VEERD_V081_BIN:-}"
REQUIRE_FI="${REQUIRE_FI:-0}"
SBFD_CASES="${SBFD_CASES:-all}"
case "$SBFD_CASES" in
  all | base | repro | guards) ;;
  *)
    echo "ERROR: SBFD_CASES must be all, base, repro or guards, got '${SBFD_CASES}'" >&2
    exit 1
    ;;
esac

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
    # Tailscale may add or remove peer host routes in table 52 while a test is
    # running. Those routes are outside the lab namespace and are not Veer's
    # write surface. Keep the rest of the host route snapshot strict.
    ip -4 route show table all 2>/dev/null | sed -E '/(^| )dev tailscale0( |$)/d' | sort
    echo "=== V6_ROUTES ==="
    ip -6 route show table all 2>/dev/null \
      | sed -E '/(^| )dev tailscale0( |$)/d; s/ expires [0-9]+sec//g' | sort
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
EOF
  cat >> "$cfg" <<EOF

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

netem_drops() { # <netns> <dev>
  tc -s -n "$1" qdisc show dev "$2" | awk 'match($0, /dropped [0-9]+/) && !n++ {print substr($0, RSTART + 8, RLENGTH - 8)}'
}

# The cut must have hit the traffic, and the traffic must have come back: the upper bounds on the
# outage also pass when nothing was cut. In 14 CI runs per kernel the outage of S1..S4 was never under
# 215 ms, and at least 487 packets arrived after the first loss.
cut_hit() { # <case> <outage ms> <packets received after the first loss>
  local a b
  a="$(netem_drops "${NSS[0]}" vab)"
  b="$(netem_drops "${NSS[1]}" vba)"
  if ((${a:-0} <= 0 || ${b:-0} <= 0)); then
    echo "FAIL $1: netem did not drop on both ends of the cut (vab=${a:-0} vba=${b:-0})" >&2
    exit 1
  fi
  if ((${2:-0} < 100 || ${3:-0} < 300)); then
    echo "FAIL $1: outage=${2:-0}ms (expected >= 100ms), ${3:-0} packets after the first loss (expected >= 300)" >&2
    exit 1
  fi
}

RESULTS=()
NEW_FAILED=0
SKIPPED=0

skip_case() { # <tag> <variable of the missing binary> <REQUIRE_* variable>
  if [[ "${!3:-0}" == "1" ]]; then
    echo "FAIL [$1] $2 not set or not executable, and $3=1" >&2
    RESULTS+=("[$1] MISSING ($2, $3=1)")
    NEW_FAILED=$((NEW_FAILED + 1))
  else
    echo "SKIP [$1] $2 not set or not executable"
    RESULTS+=("[$1] SKIP ($2 not set or not executable)")
    SKIPPED=$((SKIPPED + 1))
  fi
}

# S1..S8 (and S6) stop at their first failure.
if [[ "$SBFD_CASES" == "all" || "$SBFD_CASES" == "base" ]]; then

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
cut_hit "S1" "$s1_outage" "$s1_after"
[[ "${s1_outage:-9999}" -le 350 ]] || { echo "FAIL S1: outage=${s1_outage}ms (> 350ms)" >&2; exit 1; }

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
  echo "FAIL S2: fo=${fo_s2a}/${fo_s2b} bd=${bd_s2a} rep=${rep_s2a} outage=${s2_outage}ms (> 360ms)" >&2
  exit 1
}
cut_hit "S2" "$s2_outage" "$s2_after"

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
  cut_hit "S3-red" "$s3r_outage" "$s3r_after"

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
  cut_hit "S3-green" "$s3g_outage" "$s3g_after"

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
  cut_hit "S3b" "$s3b_outage" "$s3b_after"
else
  skip_case "S3" VEERD_FI_BIN REQUIRE_FI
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
  echo "FAIL S4: fo=${fo_s4a} bd=${bd_s4a} rep=${rep_s4a} outage=${s4_outage}ms (> 350ms)" >&2
  exit 1
}
cut_hit "S4" "$s4_outage" "$s4_after"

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
# B's route audit may write the tables back, so its marked reflector copies are dropped as well:
# whatever answers A's backup slot from here on is the unmarked legacy copy.
ip netns exec "${NSS[1]}" nft add table ip veers7
ip netns exec "${NSS[1]}" nft 'add chain ip veers7 out { type filter hook output priority 0; policy accept; }'
ip netns exec "${NSS[1]}" nft add rule ip veers7 out udp sport 52020 meta mark != 0x0 counter drop
sleep 0.5 # B answers with marked copies while its tables are there: the rule has something to drop
leg_s7_0="$(metric_val 19401 'te_sbfd_reply_first_leg_total{leg="legacy"}')"
ip -n "${NSS[1]}" route flush table 1031
ip -n "${NSS[1]}" route flush table 1032
sleep 1.5
bu_s7="$(metric_val 19401 'te_sbfd_backup_up{policy="c30"}')"
rep_s7="$(metric_val 19401 'te_sbfd_replay_drops_total{policy="c30"}')"
leg_s7_1="$(metric_val 19401 'te_sbfd_reply_first_leg_total{leg="legacy"}')"
drop_s7="$(ip netns exec "${NSS[1]}" nft list table ip veers7 | awk '{for (i = 1; i < NF; i++) if ($i == "packets" && !n++) print $(i + 1)}')"
echo "  S7 result: A backup_up=${bu_s7} replay_drops=${rep_s7} legacy_first=${leg_s7_0}->${leg_s7_1} marked_dropped=${drop_s7}"
[[ "${drop_s7:-0}" -gt 0 && "${leg_s7_1:-0}" -gt "${leg_s7_0:-0}" ]] || { echo "FAIL S7: B's marked copies were not cut off, or no legacy copy reached A" >&2; exit 1; }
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
else
  skip_case "S8-red" VEERD_FI_BIN REQUIRE_FI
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
else
  skip_case "S6" VEERD_V06_BIN REQUIRE_V06
fi

fi # SBFD_CASES: S1..S8

# ---------------------------------------------------------------------------------------------
# S9..S17 reproduce three P1 defects of Color 30 S-BFD (present since v0.7.0) and assert the CORRECT
# behaviour. S18 reproduces a false failover after a shared silence, S19 one on replies that were
# already on their way when the headend's egress dropped. N* and G* are guards against false
# failover; N10 stalls the peer's reflector.
# Every case runs in its own subshell so that one failure does not hide the others; the script
# prints a summary table and exits non-zero at the end.
# ---------------------------------------------------------------------------------------------
NS_A="${NSS[0]}"
NS_B="${NSS[1]}"
NS_C="${NSS[2]}"
NS_D="${NSS[3]}"
# Substrings of the SID list of the Color 30 route in table 1030. A_* is on node A towards B.
A_DIRECT='fd7e:7e00:2:d010::'
A_VIA_C='fd7e:7e00:3:2:d010::'
A_VIA_D='fd7e:7e00:4:2:d010::'
B_DIRECT='fd7e:7e00:1:d010::'
B_VIA_C='fd7e:7e00:3:1:d010::'
FO='te_sbfd_failover_total{policy="c30"}'
PF='te_sbfd_primary_failed{policy="c30"}'
PU='te_sbfd_primary_up{policy="c30"}'
BU='te_sbfd_backup_up{policy="c30"}'
EN='te_sbfd_enabled{policy="c30"}'
NPID=()

# Milliseconds since boot (10 ms steps), only for differences. Not `date`: CI virtual machines step
# the wall clock back, and a window start read after a step lies before events already logged.
now_ms() {
  local up _
  read -r up _ < /proc/uptime
  echo "$((10#${up/./} * 10))"
}

sleep_until() { # <now_ms value>
  local d=$(($1 - $(now_ms)))
  if ((d > 0)); then
    sleep "$((d / 1000)).$(printf '%03d' $((d % 1000)))"
  fi
}

m() { # <port> <metric>: the value, or NA; never fails
  local v
  v="$(metric_val "$1" "$2" 2>/dev/null)" || true
  echo "${v:-NA}"
}

fail() {
  echo "FAIL [${CASE}] $*" >&2
  FAILS=$((FAILS + 1))
}

vacuous() { # the fault or precondition was not in effect, so the case proves nothing
  echo "VACUOUS [${CASE}] $*" >&2
  VAC=$((VAC + 1))
}

expect_eq() { # <what> <actual> <expected>
  if [[ "$2" != "$3" ]]; then
    fail "$1 = $2, expected $3"
  fi
}

# --- faults ---------------------------------------------------------------------------------
# SRv6-only blackhole of one locator: IPv4 hop probes, LSAs and carrier are unaffected.
gray() { # <netns> <locator id> <dev of the route being replaced>
  ip -n "$1" -6 route del "fd7e:7e00:$2::/48" dev "$3"
  ip -n "$1" -6 route add blackhole "fd7e:7e00:$2::/48"
}

heal() { # <netns> <locator id> <via> <dev>
  ip -n "$1" -6 route del blackhole "fd7e:7e00:$2::/48"
  ip -n "$1" -6 route add "fd7e:7e00:$2::/48" via "$3" dev "$4" metric 1024 proto 4
}

restore_end() { # <netns> <own node id>: undo a gray of the node's own locator
  ip -n "$1" -6 route del blackhole "fd7e:7e00:$2::/48"
  ip -n "$1" -6 route replace "fd7e:7e00:$2::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
}

is_gray() { # <netns> <locator id>
  local r
  r="$(ip -n "$1" -6 route show "fd7e:7e00:$2::/48")"
  [[ "$r" == *blackhole* ]]
}

cut_link() { # <netns> <dev> <delay ms>
  tc -n "$1" qdisc replace dev "$2" root netem delay "$3ms" loss 100%
}

expect_netem_drops() { # <netns> <dev>
  local d
  d="$(netem_drops "$1" "$2")"
  if ((${d:-0} <= 0)); then
    vacuous "netem on $2 dropped nothing"
  fi
}

# Drops only B's unmarked S-BFD reflector copy (the legacy return); SO_MARK copies still leave.
nft_drop_legacy_reply_b() {
  ip netns exec "$NS_B" nft add table ip veerfi
  ip netns exec "$NS_B" nft 'add chain ip veerfi out { type filter hook output priority 0; policy accept; }'
  ip netns exec "$NS_B" nft add rule ip veerfi out udp sport 52020 meta mark 0x0 counter drop
}

nft_drop_count_b() {
  ip netns exec "$NS_B" nft list table ip veerfi \
    | awk '{for (i = 1; i < NF; i++) if ($i == "packets" && !n++) print $(i + 1)}'
}

# --- configuration and daemons --------------------------------------------------------------
# The first computation can run before every link is in the graph, and hold-down then keeps what it
# installed for min_hold_s: 30 s by default, longer than a case's sample window (seen in CI: both
# ends installed via-C, 50 ms one-way against 30 ms direct). A case that relies on the direct path
# waits for it before its fault or its window, with min_hold_2s so that the move takes seconds.
wait_direct() { # <A|B> [timeout s]
  local sid="$A_DIRECT"
  if [[ "$1" == "B" ]]; then
    sid="$B_DIRECT"
  fi
  wait_route "$1" "$sid" "${2:-15}"
}

min_hold_2s() { # <node id>...
  local n
  for n in "$@"; do
    sed -i '1i min_hold_s = 2' "${TMP_DIR}/n${n}.toml"
  done
}

static_b_return() {
  ip -n "$NS_B" route replace 10.99.1.0/24 encap seg6 mode encap.red segs "$B_DIRECT" dev sr0 table 1030
}

s1_topology() { build_topology 30 30 25 25 25 25 35 35 35 35; }
# Direct 30 ms one-way, via-C 10 ms, via-D 70 ms.
cheap_c_topology() { build_topology 30 30 5 5 5 5 35 35 35 35; }

one_sided_cfgs() { # Color 30 on A only; B has a static return route
  write_all_cfgs 20 200 0
  static_b_return
}

start_node() { # <node id> [log file name]
  "$VEERD_BIN" --config "${TMP_DIR}/n$1.toml" > "${TMP_DIR}/${2:-n$1.log}" 2>&1 &
  NPID[$1]=$!
  PIDS+=("$!")
}

start_nodes() {
  local n
  for n in "$@"; do
    start_node "$n"
  done
}

start_fi_node() { # <node id> <log file name> <VAR=value>
  env "$3" "$VEERD_FI_BIN" --config "${TMP_DIR}/n$1.toml" > "${TMP_DIR}/$2" 2>&1 &
  NPID[$1]=$!
  PIDS+=("$!")
}

# B's binary for start_four.
B_BIN="$VEERD_BIN"

start_four() {
  start_all "$VEERD_BIN" "$B_BIN" "" ""
  NPID[1]="${PIDS[0]}"
  NPID[2]="${PIDS[1]}"
}

kill_node() { # <node id>
  kill "${NPID[$1]}"
  wait "${NPID[$1]}" 2>/dev/null || true
}

# --- route history --------------------------------------------------------------------------
route_of() { # <A|B>: the SID of the Color 30 route towards the other headend, or "-"
  local ns="$NS_A" pfx="10.99.2.0/24" r
  if [[ "$1" == "B" ]]; then
    ns="$NS_B"
    pfx="10.99.1.0/24"
  fi
  r="$(ip -n "$ns" route show table 1030 "$pfx" 2>/dev/null)" || true
  if [[ -z "$r" ]]; then
    echo "-"
  elif [[ "$r" =~ (fd7e:7e00:[0-9a-f:]+) ]]; then
    echo "${BASH_REMATCH[1]}"
  else
    echo "no-segs"
  fi
}

# Records every change of both headend routes (sampled every 0.2 s) for assertions and diagnostics.
start_recorder() {
  : > "$HIST"
  rm -f "${HIST}.pass"
  (
    set +e
    trap - EXIT
    last_a=""
    last_b=""
    while :; do
      t="$(now_ms)"
      a="$(route_of A)"
      b="$(route_of B)"
      if [[ "$a" != "$last_a" ]]; then
        printf '%s\tA\t%s\n' "$t" "$a"
        last_a="$a"
      fi
      if [[ "$b" != "$last_b" ]]; then
        printf '%s\tB\t%s\n' "$t" "$b"
        last_b="$b"
      fi
      # When this pass began: recorder_sync waits for one that began after its call.
      echo "$t" > "${HIST}.pass.tmp" 2>/dev/null && mv -f "${HIST}.pass.tmp" "${HIST}.pass" 2>/dev/null
      sleep 0.2
    done
  ) >> "$HIST" &
  REC_PID=$!
}

hist_window() { # <A|B> <from ms> <to ms>: every route value in effect during the window
  awk -F'\t' -v e="$1" -v a="$2" -v b="$3" '
    $2 == e {
      if ($1 <= a) cur = $3
      else if ($1 <= b) {
        if (!p) { print (cur == "" ? "-" : cur); p = 1 }
        print $3
      }
    }
    END { if (!p) print (cur == "" ? "-" : cur) }' "$HIST"
}

recorder_alive() {
  if ! kill -0 "$REC_PID" 2>/dev/null || [[ ! -s "$HIST" ]]; then
    vacuous "route recorder is not running"
  fi
}

# The recorder logs a change on its next pass, stamped with when that pass began, and on a loaded
# runner one pass can outlast any fixed sleep (seen in CI: N3 failed on a window that began before
# the route it had just waited for was logged). Returns once a pass that began after this call has
# finished, so every change made before the call is in the history with an earlier timestamp.
recorder_sync() {
  local t n p
  t="$(now_ms)"
  for n in $(seq 1 100); do
    p="$(cat "${HIST}.pass" 2>/dev/null)" || p=""
    if [[ "$p" =~ ^[0-9]+$ ]] && ((p >= t)); then
      return 0
    fi
    sleep 0.05
  done
  vacuous "the route recorder finished no pass within 5 s"
}

expect_never() { # <A|B> <from ms> <to ms> <substring> <what>
  local w
  recorder_alive
  w="$(hist_window "$1" "$2" "$3")"
  if grep -qF -- "$4" <<< "$w"; then
    fail "route_$1 contained $5 ($4)"
  fi
}

expect_only() { # <A|B> <from ms> <to ms> <substring> <what>
  local w
  recorder_alive
  w="$(hist_window "$1" "$2" "$3")"
  if grep -qvF -- "$4" <<< "$w"; then
    fail "route_$1 was not always $5 ($4)"
  fi
}

wait_route() { # <A|B> <substring> <timeout s>
  local end r
  end=$(($(now_ms) + $3 * 1000))
  while :; do
    r="$(route_of "$1")"
    if [[ "$r" == *"$2"* ]]; then
      return 0
    fi
    if (($(now_ms) >= end)); then
      return 1
    fi
    sleep 0.1
  done
}

wait_any_route() { # <A|B> <timeout s>
  wait_route "$1" 'fd7e:7e00:' "$2"
}

wait_metric() { # <port> <metric> <value> <timeout s>
  local end
  end=$(($(now_ms) + $4 * 1000))
  while :; do
    if [[ "$(m "$1" "$2")" == "$3" ]]; then
      return 0
    fi
    if (($(now_ms) >= end)); then
      return 1
    fi
    sleep 0.2
  done
}

# A (or B) has failed over exactly once and installed the given route.
wait_failover() { # <A|B> <substring> <timeout s>
  local port=19401
  if [[ "$1" == "B" ]]; then
    port=19402
  fi
  wait_metric "$port" "$FO" 1 "$3" && wait_route "$1" "$2" "$3"
}

# A's graph holds both edges of the path through C, up. Neighbor probes and LSAs are IPv4, so the
# SRv6 blackholes of these cases do not hide them. A case that asserts A does not use some path after
# C joined proves nothing without this.
expect_c_known() { # <when>
  curl -sf --max-time 2 http://127.0.0.1:19401/v1/graph | python3 -c '
import json, sys
up = {(e["src"], e["dst"]) for e in json.load(sys.stdin)["edges"] if not e["link_down"]}
sys.exit(0 if {(1, 3), (3, 2)} <= up else 1)' || vacuous "A's graph has no path through C $1"
}

# A moved onto the path through C between the two times. Without that, C carried no traffic.
expect_c_used() { # <from ms> <to ms>
  recorder_sync
  hist_window A "$1" "$2" | grep -F -- "$A_VIA_C" > /dev/null || vacuous "route_a was never via-C after C joined"
}

# --- delivery -------------------------------------------------------------------------------
expect_delivery() { # <sending end A|B>: 2 s at 200 pps to the other headend must arrive >= 99%
  local src="$NS_A" dst="$NS_B" sip="10.99.1.1" dip="10.99.2.1" rp pct
  local sent="${TMP_DIR}/${CASE}_$1_sent.csv" recv="${TMP_DIR}/${CASE}_$1_recv.csv"
  if [[ "$1" == "B" ]]; then
    src="$NS_B" dst="$NS_A" sip="10.99.2.1" dip="10.99.1.1"
  fi
  rm -f "$sent" "$recv"
  ip netns exec "$dst" ip vrf exec vrf-c10 \
    "$AB_PROBE_BIN" recv --bind "${dip}:52099" --out "$recv" --duration-s 8 \
    > "${TMP_DIR}/ab-srv.log" 2>&1 &
  rp=$!
  sleep 0.3
  ip netns exec "$src" ip vrf exec vrf-c10 \
    "$AB_PROBE_BIN" send --bind "${sip}:0" --target "${dip}:52099" \
    --pps 200 --duration-s 2 --sent-out "$sent" --dir-tag 1 \
    > "${TMP_DIR}/ab-cli.log" 2>&1 || true
  sleep 0.5
  kill -TERM "$rp" 2>/dev/null || true
  wait "$rp" 2>/dev/null || true
  pct="$(python3 - "$sent" "$recv" <<'PY'
import csv, sys
sent = {r["seq"] for r in csv.DictReader(open(sys.argv[1]))}
recv = {r["seq"] for r in csv.DictReader(open(sys.argv[2]))}
assert len(sent) >= 300, f"sender only sent {len(sent)} packets"
print(f"{100.0 * len(sent & recv) / len(sent):.1f}")
PY
)"
  echo "  [${CASE}] delivery from $1: ${pct}%"
  if ! awk -v p="$pct" 'BEGIN { exit !(p >= 99.0) }'; then
    fail "delivery from $1 = ${pct}%, expected >= 99%"
  fi
}

# --- case runner ----------------------------------------------------------------------------
case_diag() {
  local f port ns
  echo "---- [${CASE}] diagnostics ----"
  echo "route history (changes only; seconds since case start):"
  if [[ -f "$HIST" ]]; then
    awk -F'\t' -v t0="$CASE_T0" '{printf "  +%8.2f %s %s\n", ($1 - t0) / 1000, $2, $3}' "$HIST" | tail -n 60
  fi
  for port in 19401 19402; do
    echo "S-BFD metrics on port ${port}:"
    curl -sf --max-time 2 "http://127.0.0.1:${port}/metrics" \
      | grep -E '^te_sbfd_(enabled|primary_up|backup_up|primary_failed|failover_total|both_slots_dead_total|late_arm_failovers_total|reply_first_leg_total|replay_drops_total)' \
      | sed 's/^/  /' || echo "  (none)"
  done
  for ns in "${NSS[@]}"; do
    ip -n "$ns" -6 route show type blackhole 2>/dev/null | sed "s/^/  ${ns}: /" || true
  done
  for f in n1.log n1.restart.log n2.log n2.restart.log n3.log; do
    if [[ -f "${TMP_DIR}/${f}" ]]; then
      echo "tail of ${f}:"
      tail -n 25 "${TMP_DIR}/${f}" | sed 's/^/  /'
    fi
  done
  echo "---- [${CASE}] end of diagnostics ----"
}

case_exit() {
  local rc=$?
  set +e
  if [[ "$FINISHED" != "1" ]]; then
    echo "FAIL [${CASE}] aborted by a setup or command error (exit ${rc})" >&2
    case_diag >&2
  fi
  if [[ -n "$REC_PID" ]]; then
    kill "$REC_PID" 2>/dev/null
    wait "$REC_PID" 2>/dev/null
  fi
  stop_daemons
}

finish_case() {
  FINISHED=1
  if ((FAILS == 0 && VAC == 0)); then
    echo "PASS [${CASE}]"
    exit 0
  fi
  case_diag >&2
  if ((FAILS > 0)); then
    exit 10
  fi
  exit 11
}

run_case() { # <tag> <repro|guard> <function>
  local rc status t0=$SECONDS
  echo "=== [$1] $3 ==="
  # Not inside `if`/`||`: that would disable errexit within the case.
  set +e
  (
    set -e
    CASE="$1"
    CASE_T0="$(now_ms)"
    FAILS=0
    VAC=0
    FINISHED=0
    REC_PID=""
    HIST="${TMP_DIR}/${CASE}_hist.tsv"
    trap case_exit EXIT
    rm -f "${TMP_DIR}"/n*.log
    "$3"
    finish_case
  )
  rc=$?
  set -e
  case "$2:$rc" in
    repro:0) status="GREEN" ;;
    repro:10) status="RED" ;;
    repro:11) status="RED (VACUOUS)" ;;
    repro:*) status="RED (ERROR)" ;;
    guard:0) status="PASS" ;;
    guard:10) status="FAIL" ;;
    guard:11) status="VACUOUS" ;;
    *) status="ERROR" ;;
  esac
  if ((rc != 0)); then
    NEW_FAILED=$((NEW_FAILED + 1))
  fi
  RESULTS+=("[$1] ${status} ($((SECONDS - t0)) s)")
}

# --- reproduction cases ---------------------------------------------------------------------

# A path S-BFD declared dead must not be offered and installed again.
case_s9() {
  local t_fo t_end
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  if [[ "$CASE" == "S9i" ]]; then
    sed -i '1i offload_compute_thread = false' "${TMP_DIR}/n1.toml"
  fi
  start_recorder
  start_nodes 1 2 4
  wait_direct A || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_D" 5 || { fail "no failover to via-D after the gray fault"; return 0; }
  sleep 0.5 # let the recorder log the new route before a window starts here
  recorder_sync
  t_fo="$(now_ms)"
  sleep 3
  start_nodes 3
  sleep 15
  expect_c_known "15 s after C started"
  sleep 10
  t_end="$(now_ms)"
  expect_c_known "at the end of the window"
  expect_c_used "$t_fo" "$t_end"
  is_gray "$NS_A" 2 || vacuous "blackhole route on A is gone"
  expect_never A "$t_fo" "$t_end" "$A_DIRECT" "the dead direct path"
  expect_delivery A
  expect_eq "failover_total" "$(m 19401 "$FO")" 1
}

# The latch belongs to the failed path: another path answering is not recovery.
case_s10() {
  local t0 t_c v samples=0 cleared=0 t_cut
  cheap_c_topology
  one_sided_cfgs
  start_recorder
  start_nodes 1 2 4
  # min_hold_s stays at 30 here, so an initial via-D (70 ms) takes that long to give way to direct.
  wait_direct A 40 || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  t0="$(now_ms)"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_D" 5 || { fail "no failover to via-D after the gray fault"; return 0; }
  sleep_until $((t0 + 1000))
  start_nodes 3
  t_c="$(now_ms)"
  sleep_until $((t0 + 2000))
  while :; do
    v="$(m 19401 "$PF")"
    if [[ "$v" != "NA" ]]; then
      samples=$((samples + 1))
      if [[ "$v" != "1" ]]; then
        cleared=$((cleared + 1))
      fi
    fi
    if [[ "$(route_of A)" == *"$A_VIA_C"* ]] || (($(now_ms) >= t0 + 45000)); then
      break
    fi
    sleep 0.5
  done
  echo "  [${CASE}] cut A-C $(($(now_ms) - t_c)) ms after C started; route_a=$(route_of A)"
  is_gray "$NS_A" 2 || vacuous "blackhole route on A is gone"
  # Without C carrying the traffic, cutting A-C below tests nothing.
  [[ "$(route_of A)" == *"$A_VIA_C"* ]] || vacuous "route_a is not via-C when A-C is cut: $(route_of A)"
  expect_c_known "before the A-C cut"
  ((samples > 0)) || vacuous "no primary_failed sample before the cut"
  ((cleared == 0)) || fail "primary_failed was not 1 in ${cleared} of ${samples} samples while direct stayed dead"
  sleep 0.5
  recorder_sync
  t_cut="$(now_ms)"
  cut_link "$NS_A" vac 5
  cut_link "$NS_C" vca 5
  sleep 15
  expect_netem_drops "$NS_A" vac
  recorder_alive
  v="$(hist_window A "$t_cut" $((t_cut + 5000)))"
  grep -qF -- "$A_VIA_D" <<< "$v" || fail "route_a did not reach via-D within 5 s of the A-C cut"
  expect_never A "$t_cut" "$(now_ms)" "$A_DIRECT" "the dead direct path after the A-C cut"
  expect_delivery A
}

# No slot-0 reply ever: the primary was dead when it was installed.
case_s11() {
  local ti
  s1_topology
  one_sided_cfgs
  min_hold_2s 1
  gray "$NS_A" 2 vab
  start_recorder
  start_four
  wait_any_route A 20 || { fail "no route installed within 20 s"; return 0; }
  ti="$(now_ms)"
  sleep_until $((ti + 30000))
  is_gray "$NS_A" 2 || vacuous "blackhole route on A is gone"
  echo "  [${CASE}] primary_up=$(m 19401 "$PU") backup_up=$(m 19401 "$BU") failover_total=$(m 19401 "$FO")"
  expect_never A $((ti + 15000)) $((ti + 30000)) "$A_DIRECT" "the dead direct path"
  expect_delivery A
  v="$(m 19401 "$FO")"
  [[ "$v" == "0" || "$v" == "1" ]] || fail "failover_total = ${v}, expected <= 1"
}

# As S11 with reciprocal policies and a one-way fault: A must leave, B must not.
case_s12() {
  local ti t_end
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  gray "$NS_A" 2 vab
  start_recorder
  start_four
  wait_any_route A 20 || { fail "A installed no route within 20 s"; return 0; }
  wait_any_route B 20 || { fail "B installed no route within 20 s"; return 0; }
  wait_direct B || fail "B never installed direct (failover_total=$(m 19402 "$FO"))"
  sleep 0.5
  recorder_sync
  ti="$(now_ms)"
  sleep_until $((ti + 35000))
  t_end="$(now_ms)"
  is_gray "$NS_A" 2 || vacuous "blackhole route on A is gone"
  expect_never A $((ti + 15000)) "$t_end" "$A_DIRECT" "the dead direct path"
  expect_only B "$ti" "$t_end" "$B_DIRECT" "direct (healthy side)"
  expect_eq "B failover_total" "$(m 19402 "$FO")" 0
  expect_eq "B primary_up" "$(m 19402 "$PU")" 1
  expect_delivery A
  expect_delivery B
}

# Arm both headends, blackhole A-B in both directions (SRv6 only), expect both on via-C.
restart_setup() {
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_four
  wait_direct A || vacuous "A is not on direct before the fault"
  wait_direct B || vacuous "B is not on direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  gray "$NS_A" 2 vab
  gray "$NS_B" 1 vba
  SETUP_OK=0
  if wait_failover A "$A_VIA_C" 5 && wait_failover B "$B_VIA_C" 5; then
    SETUP_OK=1
  fi
}

case_s13() {
  local t_r t_end
  restart_setup
  ((SETUP_OK)) || { fail "no failover to via-C on both ends"; return 0; }
  kill_node 1
  [[ "$(route_of A)" == *"$A_VIA_C"* ]] || vacuous "route_a did not survive the SIGTERM of A"
  t_r="$(now_ms)"
  start_node 1 n1.restart.log
  sleep_until $((t_r + 35000))
  t_end="$(now_ms)"
  is_gray "$NS_A" 2 && is_gray "$NS_B" 1 || vacuous "a blackhole route is gone"
  expect_never A $((t_r + 20000)) "$t_end" "$A_DIRECT" "the dead direct path"
  expect_never B $((t_r + 20000)) "$t_end" "$B_DIRECT" "the dead direct path"
  # The restarted A keeps the route via-C. Without the restart hold it installs the dead direct path
  # again and fails over from it, which the window above is too late to see.
  expect_eq "A failover_total" "$(m 19401 "$FO")" 0
  expect_eq "B failover_total" "$(m 19402 "$FO")" 1
  expect_delivery A
}

# Switching onto an already dead path without a restart.
case_s14() {
  local t_c t_end
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_nodes 1 2 4
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_C" 3 sr0
  t_c="$(now_ms)"
  start_nodes 3
  sleep_until $((t_c + 20000))
  expect_c_known "20 s after C started"
  sleep_until $((t_c + 35000))
  t_end="$(now_ms)"
  expect_c_known "at the end of the window"
  expect_c_used "$t_c" "$((t_c + 20000))"
  is_gray "$NS_C" 3 || vacuous "blackhole of C's uSID did not survive C's startup"
  expect_never A $((t_c + 20000)) "$t_end" "$A_VIA_C" "the dead via-C path"
  expect_delivery A
}

# Both headends restart during a bidirectional failover.
case_s15() {
  local t_r t_end
  restart_setup
  ((SETUP_OK)) || { fail "no failover to via-C on both ends"; return 0; }
  kill_node 1
  kill_node 2
  [[ "$(route_of A)" == *"$A_VIA_C"* && "$(route_of B)" == *"$B_VIA_C"* ]] \
    || vacuous "a route did not survive the SIGTERM"
  t_r="$(now_ms)"
  start_node 1 n1.restart.log
  start_node 2 n2.restart.log
  sleep_until $((t_r + 35000))
  t_end="$(now_ms)"
  is_gray "$NS_A" 2 && is_gray "$NS_B" 1 || vacuous "a blackhole route is gone"
  expect_never A $((t_r + 20000)) "$t_end" "$A_DIRECT" "the dead direct path"
  expect_never B $((t_r + 20000)) "$t_end" "$B_DIRECT" "the dead direct path"
  expect_delivery A
  expect_delivery B
}

# While S-BFD is suspended on a remembered path, an unproven (and dead) path must not be installed.
case_s16() {
  local t_c t_end
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_nodes 1 2 4
  wait_direct A || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_D" 5 || { fail "no failover to via-D after the gray fault"; return 0; }
  sleep 0.5
  gray "$NS_C" 3 sr0
  t_c="$(now_ms)"
  start_nodes 3
  sleep_until $((t_c + 25000))
  t_end="$(now_ms)"
  is_gray "$NS_C" 3 || vacuous "blackhole of C's uSID did not survive C's startup"
  is_gray "$NS_A" 2 || vacuous "blackhole route on A is gone"
  expect_only A "$t_c" "$t_end" "$A_VIA_D" "via-D"
  expect_delivery A
  expect_eq "failover_total" "$(m 19401 "$FO")" 1
  restore_end "$NS_C" 3
  wait_route A "$A_VIA_C" 15 || fail "route_a did not reach via-C within 15 s of restoring C"
}

restore_link() { # <netns> <dev> <delay ms>: undo cut_link
  tc -n "$1" qdisc replace dev "$2" root netem delay "$3ms"
}

# Traffic left on the remembered path as the last resort, which heals and dies again while a clean
# path is back: it is left at once, hold-down (30 s here) notwithstanding.
case_s17() {
  s1_topology
  one_sided_cfgs
  start_recorder
  start_nodes 1 2 3
  wait_direct A 40 || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_C" 5 || { fail "no failover to via-C after the gray fault"; return 0; }
  cut_link "$NS_A" vac 25
  cut_link "$NS_C" vca 25
  wait_route A "$A_DIRECT" 10 || { vacuous "no last-resort return to direct"; return 0; }
  # Healed for less than the 10 s recovery hold, so direct is still remembered when it dies again.
  heal "$NS_A" 2 fd7e:98:12::2 vab
  sleep 2
  restore_link "$NS_A" vac 25
  restore_link "$NS_C" vca 25
  sleep 4
  [[ "$(m 19401 "$PF")" == "1" ]] || vacuous "direct was forgotten before the second fault"
  [[ "$(route_of A)" == *"$A_DIRECT"* ]] || vacuous "route_a left direct before the second fault"
  gray "$NS_A" 2 vab
  wait_route A "$A_VIA_C" 8 || fail "route_a still on the dead remembered path after 8 s: $(route_of A)"
  sleep 1
  expect_delivery A
}

# --- shared silence that ends (S18, N10) ----------------------------------------------------
# Direct 30 ms one-way, via-C 22 + 23 = 45 ms, via-D 70 ms, the same in both directions. The
# Color 30 pair is direct (slot 0) and via-C (slot 1).
#
# Both slots' probes leave in the same worker tick (period P: 20 ms and a little, as poll rounds
# up). At the far end, probe k of slot 0 arrives at 20k+30 and probe k of slot 1 at 20k+45. When a
# blip that dropped both ends at E, slot 1's probe gets through first if E falls after a slot-0
# arrival and before the next slot-1 arrival: 15 of every 20 ms. Slot 0 then follows P-15, about
# 5 ms, later. Both replies come back over the direct link (the reflector's unmarked copy takes the
# peer's active route and its primary-table copy the direct path; the via-C copy is later), so A
# sees slot 1's reply about 5 ms before slot 0's. On B's own session the replies are what the blip
# drops: A's answers to slot 0 reach B at 20k+60 and to slot 1 at 20k+75, the same 15 ms apart.
# Ten blips miss that phase every time with a probability of about 0.25^10.
slot1_first_topology() { build_topology 30 30 22 22 23 23 35 35 35 35; }

slot1_first_setup() {
  slot1_first_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_four
}

# On both ends slot 0 is bound to direct and slot 1 to via-C.
slots_on_pair() {
  [[ "$(ip -n "$NS_A" route show table 1031 2>/dev/null)" == *"$A_DIRECT"* \
    && "$(ip -n "$NS_A" route show table 1032 2>/dev/null)" == *"$A_VIA_C"* \
    && "$(ip -n "$NS_B" route show table 1031 2>/dev/null)" == *"$B_DIRECT"* \
    && "$(ip -n "$NS_B" route show table 1032 2>/dev/null)" == *"$B_VIA_C"* ]]
}

# Both ends on direct, slot 0 probing direct and slot 1 via-C, and both slots answered.
armed_on_direct() { # <label>
  wait_direct A && wait_direct B || { vacuous "$1: a route is not direct"; return 1; }
  wait_sbfd_both_up 19401 "$1-A" && wait_sbfd_both_up 19402 "$1-B" \
    || { vacuous "$1: a slot is not up"; return 1; }
  slots_on_pair || { vacuous "$1: the slots do not probe direct and via-C"; return 1; }
}

# True when the case's loop must stop: an end failed over or remembers a failed primary, or a counter
# stays unreadable over three scrapes, which makes the case vacuous.
verdict_taken() {
  local port metric v n
  for port in 19401 19402; do
    for metric in "$FO" "$PF"; do
      for n in 1 2 3; do
        v="$(m "$port" "$metric")"
        [[ "$v" == "NA" ]] || break
        sleep 0.2
      done
      if [[ "$v" != "0" ]]; then
        [[ "$v" != "NA" ]] || vacuous "port ${port}: ${metric} is unreadable"
        return 0
      fi
    done
  done
  return 1
}

# The loops check the recovery from a fault only before the next one, so this checks the last one.
expect_slots_answer_again() {
  if ! verdict_taken; then
    armed_on_direct "${CASE}-end" || true
  fi
}

expect_no_verdict() {
  expect_eq "A failover_total" "$(m 19401 "$FO")" 0
  expect_eq "A primary_failed" "$(m 19401 "$PF")" 0
  expect_eq "B failover_total" "$(m 19402 "$FO")" 0
  expect_eq "B primary_failed" "$(m 19402 "$PF")" 0
}

# Drops the SRv6 packets arriving at B on every underlay interface for the given time. Neighbor
# probes and LSAs are IPv4 and neighbor discovery is not addressed to a SID, so all of them pass.
# Sets BLIP_DROPS and BLIP_MS (an upper bound: it includes the two nft calls).
blip_srv6_into_b() { # <seconds>
  local t0
  t0="$(now_ms)"
  ip netns exec "$NS_B" nft -f - <<'EOF'
table ip6 veerblip {
  chain in {
    type filter hook prerouting priority -300; policy accept;
    iifname { "vba", "vbc", "vbd" } ip6 daddr fd7e:7e00::/32 counter drop
  }
}
EOF
  sleep "$1"
  BLIP_DROPS="$(ip netns exec "$NS_B" nft list table ip6 veerblip \
    | awk '{for (i = 1; i < NF; i++) if ($i == "packets" && !n++) print $(i + 1)}')"
  ip netns exec "$NS_B" nft delete table ip6 veerblip
  BLIP_MS=$(($(now_ms) - t0))
}

# Both slots are silent together for about 400 ms: slot 0 is declared dead (200 ms), inside the
# late-arm window (600 ms after that). The path is healthy again when the replies return, so neither
# headend may fail over, although slot 1's reply is the first to arrive.
# A verdict after any counted blip is a regression. The case is a mandatory guard.
case_s18() {
  local i=0 counted=0
  slot1_first_setup
  # Ten blips must count: one that may have outlasted the late-arm window is replaced by another.
  while ((counted < 10)); do
    ((i < 20)) || { vacuous "only ${counted} of ${i} blips lasted 750 ms or less"; break; }
    i=$((i + 1))
    armed_on_direct "${CASE}-${i}" || break
    sleep "0.$((500 + RANDOM % 20))"
    blip_srv6_into_b 0.4
    ((${BLIP_DROPS:-0} > 0)) || { vacuous "blip ${i} dropped nothing"; break; }
    if ((BLIP_MS <= 750)); then
      counted=$((counted + 1))
    else
      echo "  [${CASE}] blip ${i} not counted: it lasted up to ${BLIP_MS} ms"
    fi
    sleep 1
    if verdict_taken; then
      echo "  [${CASE}] stopping after blip ${i} (at most ${BLIP_MS} ms, ${BLIP_DROPS} packets dropped)"
      ((BLIP_MS <= 750)) || {
        vacuous "a verdict or an unreadable counter followed blip ${i}, which lasted up to ${BLIP_MS} ms, over the 750 ms limit"
        return 0
      }
      break
    fi
  done
  expect_slots_answer_again
  expect_no_verdict
}

# --- replies in flight (S19) ----------------------------------------------------------------
# Direct 30 ms one-way, via-C 200 + 200 = 400 ms, via-D 600 ms, the same in both directions. The
# Color 30 pair is direct + via-C (430 ms together; direct + via-D is 630): direct is slot 0, via-C
# slot 1. Timers: probe interval I = 20 ms, primary timeout T = 200 ms, slot-1 timeout 600 ms.
#
# Only A's egress drops SRv6, from t0 for D = 400 ms. Slot 0 (round trip r0 = 60 ms): the probes
# sent before t0 are answered, the last reply arriving at t0 + 60 - u, where u < P is the age of
# the last probe at t0 and P is the tick (20 ms and a little, as poll rounds up). Slot 0 is
# declared dead at t0 + 260 - u. Slot 1 (first copy of a reply: out over via-C, back direct, r1 =
# 430 ms): replies to probes sent before t0 keep arriving until t0 + 430. Slot 1 is probed every
# 5th tick (5P, about 103 ms); the every-tick probes of an overdue slot 0 start about t0 + 110 (the
# first tick over 50 ms after the last reply) and, until the drop ends, are all dropped.
#
# The rule fails over on a slot-1 reply that arrives in [t0 + 260 - u, t0 + 430]. That range is
# r1 - r0 - T + u = 170 + u ms long, more than 5P, so it always holds a periodic reply: the
# probability of a failover is about 1 per drop (short of a late tick of over 60 ms or a lost
# packet). The reply comes by t0 + 260 + 103 = t0 + 363, and slot 0 cannot answer before
# t0 + D + r0 = t0 + 460. After the drop slot 0 is back 370 ms before any slot-1 probe sent after
# t0: only those probes could show that the backup still works.
#
# Nothing else fires: neighbor probes and LSAs are IPv4 and pass. Slot 1's longest gap on A is about
# (t0 + D + 430) - (t0 + 327), that is about 500 ms at D = 400, under the 600 ms slot-1 timeout. On a
# longer drop it may briefly exceed 600 ms (about 700 ms at D = 600), long after the point where main
# gives its verdict, and no assertion depends on it. B hears nothing from A for D, on both slots
# together (S18's shared silence; its slot 1 leads only now and then). A silence that outlasts B's
# late-arm window gives no verdict, so the length matters only as a bound: a drop
# counts up to 900 ms, measured with its three nft calls, which took over 200 ms on the 6.12 lane.
in_flight_setup() {
  build_topology 30 30 200 200 200 200 300 300 300 300
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_four
}

# Drops the SRv6 packets leaving A on every underlay interface for the given time: A's probes and
# A's reflector replies. A seg6-encapsulated packet of local origin leaves through ip6_output, so
# it passes ip6 postrouting with nf_hooks_lwtunnel = 0 as well. Packets already queued in netem
# are past the hook and still arrive. Sets DROP_N and DROP_MS (an upper bound, as BLIP_MS).
# The drop also returns EPERM to A's own sends (by reading of source): expect A's reflector to log
# "WARN S-BFD reflector SO_MARK EPERM" and to answer B with the legacy copy only for 60 s, which does
# not change which copy B sees first.
drop_srv6_from_a() { # <seconds>
  local t0
  t0="$(now_ms)"
  ip netns exec "$NS_A" nft -f - <<'EOF'
table ip6 veerflight {
  chain out {
    type filter hook postrouting priority 0; policy accept;
    oifname { "vab", "vac", "vad" } ip6 daddr fd7e:7e00::/32 counter drop
  }
}
EOF
  sleep "$1"
  DROP_N="$(ip netns exec "$NS_A" nft list table ip6 veerflight \
    | awk '{for (i = 1; i < NF; i++) if ($i == "packets" && !n++) print $(i + 1)}')"
  ip netns exec "$NS_A" nft delete table ip6 veerflight
  DROP_MS=$(($(now_ms) - t0))
}

# A's egress is down for longer than T while replies to slot-1 probes that left before are still on
# their way. They say nothing about the backup now, and the primary is healthy when the drop ends.
# Until slot 0 answers again they cannot be told from those of a real outage of the primary: the
# verdict has to wait for the slot-1 probes sent after the drop.
case_s19() {
  local i=0 counted=0
  in_flight_setup
  # The first computations may not have via-C yet.
  for _ in $(seq 1 60); do
    ! slots_on_pair || break
    sleep 0.5
  done
  # Ten drops must count: an overlong one is replaced by another.
  while ((counted < 10)); do
    ((i < 20)) || { vacuous "only ${counted} of ${i} drops lasted 900 ms or less"; break; }
    i=$((i + 1))
    armed_on_direct "${CASE}-${i}" || break
    # Over one period of the periodic slot-1 probe.
    sleep "0.$((500 + RANDOM % 120))"
    drop_srv6_from_a 0.4
    ((${DROP_N:-0} > 0)) || { vacuous "drop ${i} dropped nothing"; break; }
    if ((DROP_MS <= 900)); then
      counted=$((counted + 1))
    else
      echo "  [${CASE}] drop ${i} not counted: it lasted up to ${DROP_MS} ms"
    fi
    sleep 1
    if verdict_taken; then
      echo "  [${CASE}] stopping after drop ${i} (at most ${DROP_MS} ms, ${DROP_N} packets dropped)"
      ((DROP_MS <= 900)) || {
        vacuous "a verdict or an unreadable counter followed drop ${i}, which lasted up to ${DROP_MS} ms, over the 900 ms limit"
        return 0
      }
      break
    fi
  done
  expect_slots_answer_again
  expect_no_verdict
}

# S16 with the proof-before-switch rule removed: the unproven, dead via-C must get installed.
case_s16_red() {
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_fi_node 1 n1.log VEER_FI_SBFD_SWITCH_NO_PROOF=1
  start_nodes 2 4
  wait_direct A || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_D" 5 || { vacuous "no failover to via-D"; return 0; }
  gray "$NS_C" 3 sr0
  start_nodes 3
  wait_route A "$A_VIA_C" 25 || fail "the unproven path was not installed: S16 cannot see the rule removed"
}

# S13 with the restart hold removed on A: A fails over once more after its restart.
case_s13_red() {
  restart_setup
  ((SETUP_OK)) || { vacuous "no failover to via-C on both ends"; return 0; }
  kill_node 1
  start_fi_node 1 n1.restart.log VEER_FI_SBFD_NO_RESTART_HOLD=1
  wait_metric 19401 "$FO" 1 30 || fail "no failover on the restarted A: S13 cannot see the hold removed"
}

# S15 with the restart hold removed on both ends: the dead direct path must come back.
case_s15_red() {
  local t_r a b
  restart_setup
  ((SETUP_OK)) || { vacuous "no failover to via-C on both ends"; return 0; }
  kill_node 1
  kill_node 2
  t_r="$(now_ms)"
  start_fi_node 1 n1.restart.log VEER_FI_SBFD_NO_RESTART_HOLD=1
  start_fi_node 2 n2.restart.log VEER_FI_SBFD_NO_RESTART_HOLD=1
  sleep_until $((t_r + 35000))
  recorder_alive
  a="$(hist_window A $((t_r + 20000)) "$(now_ms)")"
  b="$(hist_window B $((t_r + 20000)) "$(now_ms)")"
  grep -qF -- "$A_DIRECT" <<< "$a" || grep -qF -- "$B_DIRECT" <<< "$b" \
    || fail "neither end returned to direct: S15 cannot see the hold removed"
}

# --- false-failover guards ------------------------------------------------------------------

# Broken legacy return with a healthy forward path, reciprocal policies.
case_n1() {
  local t0 t_end legacy other dropped
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  nft_drop_legacy_reply_b
  start_recorder
  start_four
  wait_metric 19401 "$BU" 1 20 || { vacuous "A's backup slot never armed"; return 0; }
  wait_direct A || { fail "A never installed direct (failover_total=$(m 19401 "$FO"))"; return 0; }
  wait_metric 19401 "$BU" 1 10 || vacuous "A's backup slot did not arm again"
  sleep 0.5
  recorder_sync
  t0="$(now_ms)"
  sleep 20
  t_end="$(now_ms)"
  dropped="$(nft_drop_count_b)"
  ((${dropped:-0} > 0)) || vacuous "the nft rule dropped nothing"
  [[ "$(m 19401 "$PU")" == "0" ]] || vacuous "A primary_up is not 0, the legacy return still works"
  legacy="$(m 19401 'te_sbfd_reply_first_leg_total{leg="legacy"}')"
  [[ "$legacy" == "0" ]] || vacuous "A accepted ${legacy} legacy-leg replies"
  other=$(($(m 19401 'te_sbfd_reply_first_leg_total{leg="primary"}') + $(m 19401 'te_sbfd_reply_first_leg_total{leg="backup"}')))
  ((other > 0)) || vacuous "A got no reply on a marked leg"
  expect_eq "A failover_total" "$(m 19401 "$FO")" 0
  expect_eq "B failover_total" "$(m 19402 "$FO")" 0
  expect_eq "A primary_failed" "$(m 19401 "$PF")" 0
  expect_only A "$t0" "$t_end" "$A_DIRECT" "direct"
  expect_delivery A
}

# The same drop with a one-sided policy: both of A's slots are silent, so no verdict is possible.
case_n1b() {
  local t0 t_end dropped
  s1_topology
  one_sided_cfgs
  min_hold_2s 1
  nft_drop_legacy_reply_b
  start_recorder
  start_four
  wait_direct A 20 || { fail "A did not install direct within 20 s"; return 0; }
  sleep 0.5
  recorder_sync
  t0="$(now_ms)"
  sleep 20
  t_end="$(now_ms)"
  dropped="$(nft_drop_count_b)"
  ((${dropped:-0} > 0)) || vacuous "the nft rule dropped nothing"
  [[ "$(m 19401 "$EN")" == "1" ]] || vacuous "S-BFD session not enabled on A"
  [[ "$(m 19401 "$PU")" == "0" && "$(m 19401 "$BU")" == "0" ]] || vacuous "a slot of A is up, the return still works"
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
  expect_only A "$t0" "$t_end" "$A_DIRECT" "direct"
  expect_delivery A
}

# Peer not started. Weak by itself: without B there is no route and nothing to probe.
case_n2() {
  local v
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_nodes 1 3 4
  sleep 12
  [[ "$(route_of A)" == "-" ]] || fail "A installed a route to an absent peer: $(route_of A)"
  v="$(m 19401 "$FO")"
  [[ "$v" == "0" || "$v" == "NA" ]] || fail "failover_total = ${v} without a peer"
  [[ "$(m 19401 'te_sbfd_late_arm_failovers_total')" != "NA" ]] || vacuous "veerd on A is not serving metrics"
  start_nodes 2
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  expect_eq "A failover_total" "$(m 19401 "$FO")" 0
  expect_eq "B failover_total" "$(m 19402 "$FO")" 0
  wait_direct A || fail "route_a is not direct: $(route_of A)"
}

# Both slots silent from the start (only B's return is broken), healed later.
case_n3() {
  local t0 t_end
  s1_topology
  one_sided_cfgs
  min_hold_2s 1
  gray "$NS_B" 1 vba
  start_recorder
  start_four
  wait_direct A 20 || { fail "A did not install direct within 20 s"; return 0; }
  sleep 0.5
  recorder_sync
  t0="$(now_ms)"
  sleep 15
  t_end="$(now_ms)"
  is_gray "$NS_B" 1 || vacuous "blackhole route on B is gone"
  [[ "$(m 19401 "$EN")" == "1" ]] || vacuous "S-BFD session not enabled on A"
  [[ "$(m 19401 "$PU")" == "0" && "$(m 19401 "$BU")" == "0" ]] || vacuous "a slot of A is up, the return still works"
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
  expect_eq "both_slots_dead_total" "$(m 19401 'te_sbfd_both_slots_dead_total{policy="c30"}')" 0
  expect_only A "$t0" "$t_end" "$A_DIRECT" "direct"
  expect_delivery A
  heal "$NS_B" 1 fd7e:98:12::1 vba
  wait_sbfd_both_up 19401 "${CASE}-A-healed"
  expect_eq "failover_total after heal" "$(m 19401 "$FO")" 0
}

# Healthy restart (one-sided on purpose: a reciprocal restart silences A's reflector).
case_n4() {
  local t0 old
  s1_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_four
  wait_direct A || vacuous "primary is not direct"
  wait_sbfd_both_up 19401 "${CASE}-A"
  old="${NPID[1]}"
  sleep 0.5
  recorder_sync
  t0="$(now_ms)"
  kill_node 1
  start_node 1 n1.restart.log
  [[ "${NPID[1]}" != "$old" ]] || vacuous "A was not restarted"
  sleep 30
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
  expect_only A "$t0" "$(now_ms)" "$A_DIRECT" "direct"
  expect_eq "primary_up" "$(m 19401 "$PU")" 1
  expect_eq "backup_up" "$(m 19401 "$BU")" 1
}

# Healthy switch onto a cheaper path.
case_n5() {
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_nodes 1 2 4
  wait_sbfd_both_up 19401 "${CASE}-A"
  [[ "$(route_of A)" != *"$A_VIA_C"* ]] || vacuous "route_a was via-C before C started"
  start_nodes 3
  wait_route A "$A_VIA_C" 20 || { fail "route_a did not reach via-C within 20 s"; return 0; }
  sleep 10
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
  expect_eq "primary_up" "$(m 19401 "$PU")" 1
  expect_eq "backup_up" "$(m 19401 "$BU")" 1
}

# Soak: 90 ms one-way and 3% loss on every link, 30/240 ms timers, 120 s.
case_n6() {
  local i port end bad=0 samples=0
  build_topology 90 90 90 90 90 90 90 90 90 90
  write_all_cfgs 30 240 1
  local ends=("$NS_A vab" "$NS_B vba" "$NS_A vac" "$NS_C vca" "$NS_C vcb" "$NS_B vbc" "$NS_A vad" "$NS_D vda" "$NS_D vdb" "$NS_B vbd")
  for i in "${ends[@]}"; do
    tc -n "${i% *}" qdisc replace dev "${i#* }" root netem delay 90ms loss 3%
  done
  start_recorder
  start_four
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  end=$((SECONDS + 120))
  while ((SECONDS < end)); do
    for port in 19401 19402; do
      samples=$((samples + 1))
      if [[ "$(m "$port" "$FO")" != "0" || "$(m "$port" "$PF")" != "0" ]]; then
        bad=$((bad + 1))
      fi
    done
    sleep 2
  done
  expect_netem_drops "$NS_A" vab
  expect_netem_drops "$NS_B" vba
  for port in 19401 19402; do
    expect_eq "failover_total on ${port}" "$(m "$port" "$FO")" 0
    expect_eq "primary_failed on ${port}" "$(m "$port" "$PF")" 0
  done
  ((bad == 0)) || fail "${bad} of ${samples} samples had a failover, a latched primary or no metrics"
}

# As S14, but C's End route comes back within 1 s of the switch: no failover is warranted.
case_n7() {
  cheap_c_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_nodes 1 2 4
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_C" 3 sr0
  start_nodes 3
  wait_route A "$A_VIA_C" 20 || { fail "route_a did not reach via-C within 20 s"; return 0; }
  is_gray "$NS_C" 3 || vacuous "blackhole of C's uSID was gone before the switch"
  restore_end "$NS_C" 3
  sleep 10
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
  expect_eq "primary_up" "$(m 19401 "$PU")" 1
  [[ "$(route_of A)" == *"$A_VIA_C"* ]] || fail "route_a left via-C: $(route_of A)"
}

# Failover, heal, restart A inside the 10 s recovery hold.
case_n8() {
  local t_r
  s1_topology
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_four
  wait_direct A || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  gray "$NS_A" 2 vab
  wait_failover A "$A_VIA_C" 5 || { vacuous "no failover to restart out of"; return 0; }
  [[ "$(m 19401 "$PF")" == "1" ]] || vacuous "primary_failed is not 1 before the restart"
  heal "$NS_A" 2 fd7e:98:12::2 vab
  kill_node 1
  [[ "$(route_of A)" == *"$A_VIA_C"* ]] || vacuous "route_a did not survive the SIGTERM of A"
  t_r="$(now_ms)"
  start_node 1 n1.restart.log
  wait_route A "$A_DIRECT" 8 || fail "route_a not direct within 8 s of the restart: $(route_of A)"
  sleep_until $((t_r + 18000))
  [[ "$(route_of A)" == *"$A_DIRECT"* ]] || fail "route_a left direct: $(route_of A)"
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
}

# Exactly two paths (no D): the active backup goes link-down while a path is remembered.
g1_setup() {
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_nodes 1 2 3
  wait_direct A || vacuous "A is not on direct before the fault"
  wait_direct B || vacuous "B is not on direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  gray "$NS_A" 2 vab
  gray "$NS_B" 1 vba
  SETUP_OK=0
  if wait_failover A "$A_VIA_C" 5 && wait_failover B "$B_VIA_C" 5; then
    SETUP_OK=1
  fi
}

heal_ab() {
  heal "$NS_A" 2 fd7e:98:12::2 vab
  heal "$NS_B" 1 fd7e:98:12::1 vba
}

cut_cb() {
  cut_link "$NS_C" vcb 25
  cut_link "$NS_B" vbc 25
}

case_g1() {
  local end a b
  g1_setup
  ((SETUP_OK)) || { vacuous "no failover to via-C on both ends"; return 0; }
  heal_ab
  cut_cb
  end=$(($(now_ms) + 5000))
  while :; do
    a="$(route_of A)"
    b="$(route_of B)"
    if [[ "$a" == *"$A_DIRECT"* && "$b" == *"$B_DIRECT"* ]] || (($(now_ms) >= end)); then
      break
    fi
    sleep 0.1
  done
  [[ "$a" == *"$A_DIRECT"* && "$b" == *"$B_DIRECT"* ]] \
    || fail "routes not both direct within 5 s of the C-B cut: a=${a} b=${b}"
  expect_delivery A
  expect_delivery B
  expect_netem_drops "$NS_C" vcb
}

case_g1b() {
  g1_setup
  ((SETUP_OK)) || { vacuous "no failover to via-C on both ends"; return 0; }
  cut_cb
  sleep 3
  expect_netem_drops "$NS_C" vcb
  is_gray "$NS_A" 2 && is_gray "$NS_B" 1 || vacuous "a blackhole route is gone"
  heal_ab
  sleep 5
  expect_delivery A
  expect_delivery B
}

# A new CSPF primary (A-D-C-B) that still crosses the gray C-to-B hop must not be installed.
case_g2() {
  local t_cut
  build_topology 30 30 5 5 5 5 5 5 35 35
  add_link "$NS_D" "$NS_C" 4 3 vdc vcd 34 5 5
  one_sided_cfgs
  append_adj 4 3 "node-c" vdc 10.98.34.1 10.98.34.2
  append_adj 3 4 "node-d" vcd 10.98.34.2 10.98.34.1
  min_hold_2s 1
  start_recorder
  start_four
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_route A "$A_VIA_C" 10 || { vacuous "primary is not via-C before the fault"; return 0; }
  gray "$NS_C" 2 vcb
  wait_failover A "$A_DIRECT" 5 || { fail "no failover to direct"; return 0; }
  sleep 0.5
  recorder_sync
  t_cut="$(now_ms)"
  cut_link "$NS_A" vac 5
  cut_link "$NS_C" vca 5
  sleep 30
  is_gray "$NS_C" 2 || vacuous "blackhole route on C is gone"
  expect_netem_drops "$NS_A" vac
  # ':3:2:d010::' matches both A-C-B and A-D-C-B.
  expect_never A "$t_cut" "$(now_ms)" ':3:2:d010::' "a path across the gray C-to-B hop"
  expect_delivery A
  expect_eq "failover_total" "$(m 19401 "$FO")" 1
}

# The peer's veerd stops while its kernel keeps forwarding: both slots stop answering together,
# which says nothing about the forward path. (A's hop probes then move it off the link: not asserted.)
case_n9() {
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_four
  wait_direct A || vacuous "A is not on direct"
  wait_direct B || vacuous "B is not on direct"
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  kill_node 2
  sleep 10
  [[ "$(m 19401 "$PU")" == "0" ]] || vacuous "A's primary is still answered"
  expect_eq "failover_total" "$(m 19401 "$FO")" 0
  expect_eq "primary_failed" "$(m 19401 "$PF")" 0
}

# A primary that delivers one S-BFD probe in 12 answers every 240 ms and a little, over T = 200 ms:
# slot 0 is declared dead and answers again about 45 ms later, over and over. Slot 1 needs 90 ms for a
# round trip, so no reply to a slot-1 probe sent after the timeout is back by then: a rule that waits
# for one, and forgets the timeout once slot 0 answers (v0.8.0), never leaves this path; with a tick
# of 25 ms or more it would. Only the S-BFD probes
# are thinned (IPv4 in IPv6 without SRH, 20 + 8 + 48 B), so neighbor probes and CSPF see no loss.
# B has no Color 30 policy: it sends no such probes of its own, and A's are the only ones on vab.
case_s20() {
  local t_fo drops
  build_topology 30 30 30 30 30 30 45 45 45 45
  one_sided_cfgs
  min_hold_2s 1
  start_recorder
  start_nodes 1 2 3 4
  wait_direct A || vacuous "primary is not direct before the fault"
  wait_sbfd_both_up 19401 "${CASE}-A" || vacuous "a slot is not up before the fault"
  sleep 1
  ip netns exec "$NS_A" nft -f - <<'EOF'
table ip6 veerthin {
  chain out {
    type filter hook postrouting priority 0; policy accept;
    oifname "vab" ip6 daddr fd7e:7e00::/32 ip6 nexthdr 4 ip6 length 76 numgen inc mod 12 != 0 counter drop
  }
}
EOF
  wait_failover A "$A_VIA_C" 5 || fail "A stayed on a primary that delivers one probe in 12"
  sleep 0.5
  recorder_sync
  t_fo="$(now_ms)"
  sleep 12
  drops="$(ip netns exec "$NS_A" nft list table ip6 veerthin | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p')"
  ((${drops:-0} > 100)) || vacuous "only ${drops:-0} probes were dropped"
  expect_never A "$t_fo" "$(now_ms)" "$A_DIRECT" "the failed direct path"
  expect_delivery A
  expect_eq "failover_total" "$(m 19401 "$FO")" 1
}

# S18's topology, with B's veerd stopped and continued: its kernel keeps forwarding, and on waking
# the reflector answers the probes queued in its socket. This only smoke-tests a reflector stall.
# Slot 1's reply leads only when the stop falls in the 15 ms between a slot-0 arrival and the periodic
# slot-1 arrival (every 5th tick, about 102 ms; the extra probes of an overdue slot 0 reach B only
# about 100 ms into the stop): about 1 stop in 7, and then by microseconds, as one sendmmsg batch
# carries both replies. So a pass does not show that a stall is handled, and how often A's worker
# sees that lead has not been measured.
# A stop counts only up to 500 ms: with the 200 ms neighbor probe gap, a longer one can reach the
# neighbor probes' 700 ms silence threshold. A verdict that follows a longer one makes the case
# inconclusive, which fails the suite.
case_n10() {
  local i=0 counted=0 state t0 stop_ms
  slot1_first_setup
  while ((counted < 20)); do
    ((i < 40)) || { vacuous "only ${counted} of ${i} stops lasted 500 ms or less"; break; }
    i=$((i + 1))
    armed_on_direct "${CASE}-${i}" || break
    sleep "0.$((500 + RANDOM % 20))"
    t0="$(now_ms)"
    kill -STOP "${NPID[2]}"
    sleep 0.4
    # Nothing may abort the case before the SIGCONT: a stopped veerd cannot be torn down.
    state="$(awk '$1 == "State:" {print $2}' "/proc/${NPID[2]}/status")" || state=""
    kill -CONT "${NPID[2]}"
    stop_ms=$(($(now_ms) - t0))
    [[ "$state" == "T" ]] || { vacuous "stop ${i}: B's veerd was not seen stopped (state ${state:-unknown})"; break; }
    if ((stop_ms <= 500)); then
      counted=$((counted + 1))
    else
      echo "  [${CASE}] stop ${i} not counted: it lasted up to ${stop_ms} ms"
    fi
    sleep 1
    if verdict_taken; then
      echo "  [${CASE}] stopping after stop ${i} (at most ${stop_ms} ms)"
      ((stop_ms <= 500)) || {
        vacuous "a verdict or an unreadable counter followed stop ${i}, which lasted up to ${stop_ms} ms, over the 500 ms limit"
        return 0
      }
      break
    fi
  done
  expect_slots_answer_again
  expect_no_verdict
}

# Red control of N1: without the legacy-leg proof of the never-armed verdict the same fault fails over.
case_n1_red() {
  local dropped
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  nft_drop_legacy_reply_b
  start_recorder
  start_fi_node 1 n1.log VEER_FI_SBFD_NEVER_ARM_NO_PROOF=1
  start_nodes 2 3 4
  wait_metric 19401 "$FO" 1 30 || fail "no verdict without the proof: N1 cannot see it removed"
  dropped="$(nft_drop_count_b)"
  ((${dropped:-0} > 0)) || vacuous "the nft rule dropped nothing"
}

# S1 with B on an older release: both ends still fail over once, and A takes no harm from the old replies.
case_s1_old() { # B_BIN is set by the caller
  s1_topology
  write_all_cfgs 20 200 1
  min_hold_2s 1 2
  start_recorder
  start_four
  wait_direct A || vacuous "A is not on direct before the cut"
  wait_direct B || vacuous "B is not on direct before the cut"
  wait_sbfd_both_up 19401 "${CASE}-A"
  wait_sbfd_both_up 19402 "${CASE}-B"
  cut_link "$NS_A" vab 30
  cut_link "$NS_B" vba 30
  wait_failover A "$A_VIA_C" 5 || fail "A did not fail over once to via-C"
  wait_failover B "$B_VIA_C" 5 || fail "B (the older release) did not fail over once to via-C"
  expect_netem_drops "$NS_A" vab
  expect_delivery A
  expect_eq "A replay_drops" "$(m 19401 'te_sbfd_replay_drops_total{policy="c30"}')" 0
}

case_s1_v07() {
  B_BIN="$VEERD_V07_BIN"
  case_s1_old
}

case_s1_v081() {
  B_BIN="$VEERD_V081_BIN"
  case_s1_old
  expect_delivery B
}

case_s11_v081() {
  B_BIN="$VEERD_V081_BIN"
  case_s11
}

case_n1_v081() {
  B_BIN="$VEERD_V081_BIN"
  case_n1
}

case_s11_v07() {
  B_BIN="$VEERD_V07_BIN"
  case_s11
}

case_n1_v07() {
  B_BIN="$VEERD_V07_BIN"
  case_n1
}

# The workspace version does not change with every commit, so the version string cannot tell a
# candidate build from the release.
for old in "$VEERD_V07_BIN" "$VEERD_V081_BIN"; do
  if [[ -n "$old" && -x "$old" ]] && cmp -s "$old" "$VEERD_BIN"; then
    echo "ERROR: ${old} is the candidate binary, not an older release" >&2
    exit 1
  fi
done

# A case that needs the fault-inject or an older release binary.
run_if() { # <binary> <variable name> <REQUIRE_* variable> <tag> <repro|guard> <function>
  if [[ -n "$1" && -x "$1" ]]; then
    run_case "$4" "$5" "$6"
  else
    skip_case "$4" "$2" "$3"
  fi
}

if [[ "$SBFD_CASES" == "all" || "$SBFD_CASES" == "repro" ]]; then
  cleanup_netns
  for c in s9 s10 s11 s12 s13 s14 s15 s16 s17; do
    run_case "${c^^}" repro "case_${c}"
  done
  run_case "S18" repro case_s18
  run_case "S19" repro case_s19
  run_case "S20" repro case_s20
  run_case "S9i" repro case_s9
  run_if "$VEERD_FI_BIN" VEERD_FI_BIN REQUIRE_FI "S13-red" guard case_s13_red
  run_if "$VEERD_FI_BIN" VEERD_FI_BIN REQUIRE_FI "S15-red" guard case_s15_red
  run_if "$VEERD_FI_BIN" VEERD_FI_BIN REQUIRE_FI "S16-red" guard case_s16_red
fi
if [[ "$SBFD_CASES" == "all" || "$SBFD_CASES" == "guards" ]]; then
  cleanup_netns
  run_case "N1" guard case_n1
  run_case "N1b" guard case_n1b
  for c in n2 n3 n4 n5 n6 n7 n8 n9 g1; do
    run_case "${c^^}" guard "case_${c}"
  done
  run_case "N10" guard case_n10
  run_case "G1b" guard case_g1b
  run_case "G2" guard case_g2
  run_if "$VEERD_FI_BIN" VEERD_FI_BIN REQUIRE_FI "N1-red" guard case_n1_red
  run_if "$VEERD_V07_BIN" VEERD_V07_BIN REQUIRE_V07 "S1-v07" guard case_s1_v07
  run_if "$VEERD_V07_BIN" VEERD_V07_BIN REQUIRE_V07 "S11-v07" guard case_s11_v07
  run_if "$VEERD_V07_BIN" VEERD_V07_BIN REQUIRE_V07 "N1-v07" guard case_n1_v07
fi

if [[ "$SBFD_CASES" == "all" || "$SBFD_CASES" == "base" ]]; then
  cleanup_netns
  run_if "$VEERD_V081_BIN" VEERD_V081_BIN REQUIRE_V081 "S1-v081" guard case_s1_v081
  run_if "$VEERD_V081_BIN" VEERD_V081_BIN REQUIRE_V081 "S11-v081" guard case_s11_v081
  run_if "$VEERD_V081_BIN" VEERD_V081_BIN REQUIRE_V081 "N1-v081" guard case_n1_v081
fi

cleanup_netns
snapshot_root "${TMP_DIR}/root-after.txt"
if ((${#RESULTS[@]} > 0)); then
  echo "=== S-BFD path memory and false-failover guard summary ==="
  printf '%s\n' "${RESULTS[@]}"
fi
diff -u "${TMP_DIR}/root-before.txt" "${TMP_DIR}/root-after.txt"
if ((NEW_FAILED > 0)); then
  echo "SBFD_BIDIR_CUT_NETNS = FAIL (${NEW_FAILED} of ${#RESULTS[@]} cases)" >&2
  exit 1
fi
echo "SBFD_BIDIR_CUT_NETNS = PASS (${SKIPPED} skipped)"
