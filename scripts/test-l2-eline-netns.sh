#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# T2 real-kernel integration test for Wave 4 PR 10 Route C L2 E-Line (`docs/plans/v0.7.0.md` §2.4):
# 7-node ring PE1(1)-PE2(7) direct + PE1(1)-P2-P3-P4-P5-P6-PE2(7) 6-hop backup with CE1/CE2:
#   1. c = 1 port-mode E-Line (Color 30 S-BFD) + Flex-Algo 128 40 B VLAN 100 carrier + doctor #18,
#      hitless veerd restart, and TCX detach/reattach status on an AC
#   2. In-program max_frame drop counter (`te_l2_pw_dropped_max_frame_total`)
#   3. Hard direct cut -> parent S-BFD failover -> follower 2PC switches to c = 2 (6-hop, hdr_len=78)
#      with measured failover outage <= S-BFD timeout + 1 tick
#   4. Simulate diff (`GET /v1/plan` l2_services + zero writes)
#   M1-M5. Fault matrix (run between 4 and 5): te_l2_pw_map reload under traffic, AC delete and
#      recreate, service-removal pruning, staggered PE boot, vlan_strip asymmetric handoff
#   5. `--rollback` clears te_l2_pw_map + End.DX2 routes and leaves host root netns byte-identical.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VEERD_BIN="${VEERD_BIN:-${REPO_ROOT}/target/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-${REPO_ROOT}/target/ci-fast/veerctl}"
BPF_DIR="${BPF_DIR:-${REPO_ROOT}/ebpf}"
ATTACH_L2="${REPO_ROOT}/scripts/ebpf/attach-l2pw.sh"

for bin in "$VEERD_BIN" "$VEERCTL_BIN"; do
  [[ -x "$bin" ]] || { echo "ERROR: missing executable $bin" >&2; exit 1; }
done
if [[ ! -f "${BPF_DIR}/te_l2_pw.bpf.o" ]]; then
  make -C "${REPO_ROOT}/ebpf" te_l2_pw.bpf.o
fi
[[ -f "${BPF_DIR}/te_l2_pw.bpf.o" ]] || { echo "ERROR: missing ${BPF_DIR}/te_l2_pw.bpf.o" >&2; exit 1; }

WORK_DIR="$(mktemp -d /tmp/veer-t2-l2.XXXXXX)"
PIN1="/sys/fs/bpf/te_l2pw_t2_pe1_$$"
PIN7="/sys/fs/bpf/te_l2pw_t2_pe7_$$"
PIDS=()

# Milliseconds since boot (10 ms steps): CI virtual machines step the wall clock back.
now_ms() {
  local up _
  read -r up _ < /proc/uptime
  echo "$((10#${up/./} * 10))"
}

snapshot_root_netns() {
  local out="$1"
  {
    echo "=== IP4 ROUTES ==="
    ip -4 route show table all 2>/dev/null | sort
    echo "=== IP6 ROUTES ==="
    ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== IP4 RULES ==="
    ip -4 rule show 2>/dev/null | sort
    echo "=== IP6 RULES ==="
    ip -6 rule show 2>/dev/null | sort
    echo "=== NETNS ==="
    ip netns list 2>/dev/null | awk '{print $1}' | sort
  } > "$out"
}

stop_daemons() {
  local p
  for p in "${PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
  done
  for p in "${PIDS[@]:-}"; do
    [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
  done
  PIDS=()
}

cleanup() {
  set +e
  stop_daemons
  for i in 1 2 3 4 5 6 7; do
    ip netns del "srv6-lab-l2-n${i}" 2>/dev/null || true
  done
  ip netns del "srv6-lab-l2-ce1" 2>/dev/null || true
  ip netns del "srv6-lab-l2-ce2" 2>/dev/null || true
  ip netns del "srv6-lab-l2-ce3" 2>/dev/null || true
  ip netns del "srv6-lab-l2-ce4" 2>/dev/null || true
  rm -rf "$PIN1" "$PIN7" "$WORK_DIR"
}
trap cleanup EXIT

echo "=== T2 Route C L2 E-Line Suite (kernel $(uname -r)) ==="
for m in vrf dummy veth 8021q sch_netem nf_tables; do
  modprobe "$m" 2>/dev/null || true
done
if ! mountpoint -q /sys/fs/bpf; then
  echo "ERROR: /sys/fs/bpf is not mounted as bpffs (run: mount -t bpf bpf /sys/fs/bpf)" >&2
  exit 1
fi
snapshot_root_netns "${WORK_DIR}/root-before.txt"

# 1. Create isolated namespaces: PE1(1), P2..P6(2..6), PE2(7), CE1, CE2
for i in 1 2 3 4 5 6 7; do
  ns="srv6-lab-l2-n${i}"
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -qw \
    net.ipv4.ip_forward=1 \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0 \
    net.vrf.strict_mode=1
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 mtu 1600 up
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.sr0.seg6_enabled=1
  ip -n "$ns" -6 addr add "fd7e:7e00:${i}::1/128" dev sr0 nodad
  ip -n "$ns" -6 addr add "fd7e:7e80:${i}::1/128" dev sr0 nodad
  ip -n "$ns" sr tunsrc set "fd7e:7e00:${i}::1"
  ip -n "$ns" -6 route replace "fd7e:7e00:${i}::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
done

for ce in srv6-lab-l2-ce1 srv6-lab-l2-ce2; do
  ip netns del "$ce" 2>/dev/null || true
  ip netns add "$ce"
  ip -n "$ce" link set lo up
  ip netns exec "$ce" sysctl -qw net.ipv4.tcp_timestamps=0
done

# 2. Wire 7-node ring: direct 1<->7 (5 ms) + 6-hop 1-2-3-4-5-6-7 (2 ms/hop = 12 ms)
add_link() {
  local a="$1" b="$2" delay="$3"
  local nsa="srv6-lab-l2-n${a}" nsb="srv6-lab-l2-n${b}"
  local ifa="u${a}_${b}" ifb="u${b}_${a}"
  local sub="10.220.${a}${b}"
  local v6p="fd7e:7e10:${a}${b}"
  ip link add "$ifa" type veth peer name "$ifb"
  ip link set "$ifa" netns "$nsa"
  ip link set "$ifb" netns "$nsb"
  ip -n "$nsa" link set "$ifa" mtu 1520 up
  ip -n "$nsb" link set "$ifb" mtu 1520 up
  ip -n "$nsa" addr add "${sub}.1/30" dev "$ifa"
  ip -n "$nsb" addr add "${sub}.2/30" dev "$ifb"
  ip -n "$nsa" -6 addr add "${v6p}::1/64" dev "$ifa" nodad
  ip -n "$nsb" -6 addr add "${v6p}::2/64" dev "$ifb" nodad
  ip -n "$nsa" -6 route add "fd7e:7e00:${b}::/48" via "${v6p}::2" dev "$ifa" proto static
  ip -n "$nsb" -6 route add "fd7e:7e00:${a}::/48" via "${v6p}::1" dev "$ifb" proto static
  tc -n "$nsa" qdisc replace dev "$ifa" root netem delay "$delay"
  tc -n "$nsb" qdisc replace dev "$ifb" root netem delay "$delay"
}

add_link 1 7 5ms
add_link 1 2 2ms
add_link 2 3 2ms
add_link 3 4 2ms
add_link 4 5 2ms
add_link 5 6 2ms
add_link 6 7 2ms

# 3. Provision PE1/PE2 VRF (Color 30 S-BFD) and pure-L2 Customer ACs (ac1/ac2)
setup_pe_vrf() {
  local id="$1"
  local ns="srv6-lab-l2-n${id}"
  ip -n "$ns" link add vrf-c30 type vrf table 1030
  ip -n "$ns" link set vrf-c30 up
  ip -n "$ns" route replace unreachable default metric 4278198272 table 1030
  ip -n "$ns" link add lo-vrf type dummy
  ip -n "$ns" link set lo-vrf master vrf-c30 up
  ip -n "$ns" addr add "10.99.${id}.30/24" dev lo-vrf
  ip -n "$ns" -6 route replace "fd7e:7e00:${id}:d030::/64" encap seg6local action End.DT4 vrftable 1030 dev vrf-c30
}
setup_pe_vrf 1
setup_pe_vrf 7

# Pure-L2 ACs: addrgenmode none (zero IP addresses), MTU 1420 (<= 1480 - 14 - 4 for Flex + c=2)
provision_ac() { # <pe node id> <ac> <ce>
  ip link add "$3" type veth peer name "$2"
  ip link set "$3" netns "srv6-lab-l2-$3"
  ip link set "$2" netns "srv6-lab-l2-n$1"
  ip -n "srv6-lab-l2-n$1" link set dev "$2" addrgenmode none mtu 1420 up
  ip -n "srv6-lab-l2-$3" link set dev "$3" mtu 1420 up
  ip netns exec "srv6-lab-l2-$3" ethtool -K "$3" tso off gso off 2>/dev/null || true
}
# Port-mode address plus the VLAN 100 subinterface for the Flex-Algo 128 40 B L2 carrier.
address_ce() { # <1|2>
  local ns="srv6-lab-l2-ce$1"
  ip -n "$ns" addr add "198.51.100.$1/24" dev "ce$1"
  ip -n "$ns" link add link "ce$1" name "ce$1.100" type vlan id 100
  ip -n "$ns" link set dev "ce$1.100" mtu 1400 up
  ip -n "$ns" addr add "198.51.101.$1/24" dev "ce$1.100"
}
provision_ac 1 ac1 ce1
provision_ac 7 ac2 ce2
address_ce 1
address_ce 2

# Attach te_l2_pw TCX ingress on PE1 ac1 and PE2 ac2 (sets sr0 MAC 02:56:45:45:52:01 + AC gro off)
NETNS="srv6-lab-l2-n1" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN1" "$ATTACH_L2" ac1
NETNS="srv6-lab-l2-n7" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN7" "$ATTACH_L2" ac2

# 4. Generate ephemeral veer/v3 Ed25519 keys + signed registry.toml
PSK_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
ADMIN_PK="$("$VEERCTL_BIN" mesh keygen --out "${WORK_DIR}/admin.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
cat > "${WORK_DIR}/registry.unsigned.toml" <<EOF
generation = 1
admin_sig = ""
EOF
for i in 1 2 3 4 5 6 7; do
  npk="$("$VEERCTL_BIN" mesh keygen --out "${WORK_DIR}/n${i}.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
  cat >> "${WORK_DIR}/registry.unsigned.toml" <<EOF

[[nodes]]
node_id = ${i}
ed25519_pk = "${npk}"
roles = ["node"]
EOF
done
"$VEERCTL_BIN" mesh sign-registry \
  --admin-key "${WORK_DIR}/admin.key" \
  --in "${WORK_DIR}/registry.unsigned.toml" \
  --out "${WORK_DIR}/registry.toml" >/dev/null

# 5. Write node configs (1..7)
write_adj() {
  local out="$1" a="$2" b="$3" side="$4"
  local lo hi lip rip lv6 rv6
  if (( a < b )); then lo="$a"; hi="$b"; else lo="$b"; hi="$a"; fi
  if [[ "$side" == "1" ]]; then
    lip="10.220.${lo}${hi}.1"; rip="10.220.${lo}${hi}.2"
    lv6="fd7e:7e10:${lo}${hi}::1"; rv6="fd7e:7e10:${lo}${hi}::2"
  else
    lip="10.220.${lo}${hi}.2"; rip="10.220.${lo}${hi}.1"
    lv6="fd7e:7e10:${lo}${hi}::2"; rv6="fd7e:7e10:${lo}${hi}::1"
  fi
  cat >> "$out" <<EOF

[[probe.adjacencies]]
peer_id = ${b}
peer_name = "l2-n${b}"
iface = "u${a}_${b}"
local_addr = "${lip}"
remote_addr = "${rip}"
local_addr6 = "${lv6}"
remote_addr6 = "${rv6}"
configured_mtu = 1520
capacity_mbps = 500.0
EOF
}

for i in 1 2 3 4 5 6 7; do
  cfg="${WORK_DIR}/n${i}.toml"
  mport=$((19680 + i))
  is_pe=0
  [[ "$i" == "1" || "$i" == "7" ]] && is_pe=1
  cat > "$cfg" <<EOF
execution_mode = "apply"
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c30"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xD030
lsa_flood_ttl = 8
confirm_ticks = 1
min_hold_s = 2
hysteresis_abs_ms = 2.0
fast_probe_interval_ms = 20
fast_probe_timeout_ms = 160
# Wave 5 PR 11: usid_max_containers now defaults to 2 (11-hop c=2 activates automatically once
# all live mesh nodes advertise CAP16_MULTI_CONTAINER on Stage-0-verified Linux 6.12 / 7.0).
manage_locator_routes = false
EOF
  if [[ "$is_pe" == "1" ]]; then
    pin_d="$PIN1/maps"
    [[ "$i" == "7" ]] && pin_d="$PIN7/maps"
    cat >> "$cfg" <<EOF
manage_fwmark_rules = true
fast_probe_reflector_ip = "10.99.${i}.30"
l2_write_enabled = true
l2_pw_pin_dir = "${pin_d}"
EOF
  else
    cat >> "$cfg" <<EOF
manage_fwmark_rules = false
EOF
  fi
  cat >> "$cfg" <<EOF

[identity]
mode = "enforce"
wire_epoch = "auto"
mesh_admin_pk = "${ADMIN_PK}"
node_key_path = "${WORK_DIR}/n${i}.key"
registry_path = "${WORK_DIR}/registry.toml"
registry_state_path = "${WORK_DIR}/n${i}.reg.state"

[probe]
node_id = ${i}
node_name = "l2-n${i}"
netns = "srv6-lab-l2-n${i}"
metrics_bind = "127.0.0.1:${mport}"
probe_interval_ms = 200
psk_hex = "${PSK_HEX}"

[[flex_algos]]
algo = 128
priority = 128
metric = "quantized-baseline-delay"
cycle_epsilon_ms = 0.1
usid_slot_budget = 5
plr_hold_s = 3
ula_prefix = "fd7e:7e80"
route_proto = 201
table_id = 1601
min_link_mtu = 1480
EOF
  case "$i" in
    1)
      write_adj "$cfg" 1 7 1
      write_adj "$cfg" 1 2 1
      cat >> "$cfg" <<EOF

[[policies]]
name = "pe1-to-pe2-c30"
endpoint = 7
color = 30
objective = "disjoint-pair"
dst_prefix = "10.99.7.0/24"
table_id = 1030
service_func = 0xD030
fast_probe_dst = "10.99.7.30"
fast_probe_src = "10.99.1.30"
primary_probe_table = 1301
backup_probe_table = 1302

[[l2_services]]
name = "eline-c30"
egress = 7
color = 30
ac_iface = "ac1"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801

[[l2_services]]
name = "eline-flex"
egress = 7
color = 128
ac_iface = "ac1"
vlan = 100
vlan_strip = false
local_dx2_func = 0xF802
remote_dx2_func = 0xF802
EOF
      ;;
    7)
      write_adj "$cfg" 7 1 2
      write_adj "$cfg" 7 6 2
      cat >> "$cfg" <<EOF

[[policies]]
name = "pe2-to-pe1-c30"
endpoint = 1
color = 30
objective = "disjoint-pair"
dst_prefix = "10.99.1.0/24"
table_id = 1030
service_func = 0xD030
fast_probe_dst = "10.99.1.30"
fast_probe_src = "10.99.7.30"
primary_probe_table = 1301
backup_probe_table = 1302

[[l2_services]]
name = "eline-c30"
egress = 1
color = 30
ac_iface = "ac2"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801

[[l2_services]]
name = "eline-flex"
egress = 1
color = 128
ac_iface = "ac2"
vlan = 100
vlan_strip = false
local_dx2_func = 0xF802
remote_dx2_func = 0xF802
EOF
      ;;
    *)
      prev=$((i - 1))
      next=$((i + 1))
      write_adj "$cfg" "$i" "$prev" 2
      write_adj "$cfg" "$i" "$next" 1
      ;;
  esac
  chmod 600 "$cfg"
  "$VEERD_BIN" --config "$cfg" --check-config >/dev/null
done

# 6. Pre-flight check #18 (`l2_services`) on live PE1 netns MUST PASS
"$VEERCTL_BIN" doctor --config "${WORK_DIR}/n1.toml" --netns srv6-lab-l2-n1 --no-functional --json > "${WORK_DIR}/doc-pe1.json" || true
python3 - "${WORK_DIR}/doc-pe1.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by_id = {c["id"]: c for c in d["checks"]}
assert "l2_services" in by_id, list(by_id)
assert by_id["l2_services"]["status"] == "pass", by_id["l2_services"]
print("  [doctor #18] PASS:", by_id["l2_services"]["detail"])
PY

# 7. Launch all 7 veerd instances
for i in 1 2 3 4 5 6 7; do
  "$VEERD_BIN" --config "${WORK_DIR}/n${i}.toml" >"${WORK_DIR}/n${i}.log" 2>&1 &
  PIDS+=("$!")
done

http_get() {
  python3 - "$1" <<'PY'
import sys, urllib.request
print(urllib.request.urlopen(sys.argv[1], timeout=2).read().decode("utf-8", "replace"))
PY
}

wait_l2_up() {
  local port="$1" expected_up="$2" timeout_s="$3"
  local deadline=$((SECONDS + timeout_s))
  while (( SECONDS < deadline )); do
    if out="$(http_get "http://127.0.0.1:${port}/metrics" 2>/dev/null)"; then
      val="$(printf '%s\n' "$out" | awk '/^te_l2_pw_state\{state="up"\}/ {print $2; exit}')"
      if [[ -n "$val" && "$val" -ge "$expected_up" ]]; then
        return 0
      fi
    fi
    sleep 0.4
  done
  echo "FAIL: port ${port} did not reach te_l2_pw_state{state=\"up\"} >= ${expected_up}" >&2
  http_get "http://127.0.0.1:${port}/v1/l2" >&2 || true
  http_get "http://127.0.0.1:${port}/v1/paths" >&2 || true
  tail -n 30 "${WORK_DIR}/n1.log" >&2 || true
  tail -n 30 "${WORK_DIR}/n7.log" >&2 || true
  return 1
}

wait_sbfd_armed() {
  local port="$1" timeout_s="$2"
  local deadline=$((SECONDS + timeout_s))
  while (( SECONDS < deadline )); do
    if out="$(http_get "http://127.0.0.1:${port}/metrics" 2>/dev/null)"; then
      pri="$(printf '%s\n' "$out" | awk '/^te_sbfd_primary_up\{/ {print $2; exit}')"
      bk="$(printf '%s\n' "$out" | awk '/^te_sbfd_backup_up\{/ {print $2; exit}')"
      if [[ "$pri" == "1" && "$bk" == "1" ]]; then
        return 0
      fi
    fi
    sleep 0.4
  done
  echo "FAIL: S-BFD did not arm both primary & backup on port ${port}" >&2
  http_get "http://127.0.0.1:${port}/metrics" | grep '^te_sbfd_' >&2 || true
  if [[ "${L2_M0_ACTIVE:-0}" == "1" && "$port" == "19681" ]]; then
    l2m0_dump
  fi
  ip -n srv6-lab-l2-n1 -4 rule show >&2 || true
  ip -n srv6-lab-l2-n1 -4 route show table all >&2 || true
  ip -n srv6-lab-l2-n1 -6 route show table all >&2 || true
  tail -n 30 "${WORK_DIR}/n1.log" >&2 || true
  tail -n 30 "${WORK_DIR}/n7.log" >&2 || true
  return 1
}

echo "=== [L2-1] Waiting for CAP16_END_DX2 + c=1 port-mode + Flex-Algo 128 VLAN 100 convergence ==="
wait_l2_up 19681 2 35
wait_l2_up 19687 2 35
wait_sbfd_armed 19681 25
wait_sbfd_armed 19687 25

# Verify /v1/l2 reports c=1 (n_segs=1, hdr_len=54) on eline-c30 and Flex 40 B carrier on eline-flex
http_get "http://127.0.0.1:19681/v1/l2" > "${WORK_DIR}/l2-c1.json"
l2_1_dump() {
  echo "=== DEBUG L2-1: PE1 /v1/l2, /v1/flex, table 1601, n1.log (flex/link/failover lines, then tail) ===" >&2
  cat "${WORK_DIR}/l2-c1.json" >&2 || true
  echo >&2
  http_get "http://127.0.0.1:19681/v1/flex" >&2 || true
  echo >&2
  ip -n srv6-lab-l2-n1 -6 route show table 1601 >&2 || true
  grep -nE "flex|Flex|LINK_|failover|silent|WARN|ERROR" "${WORK_DIR}/n1.log" | tail -n 120 >&2 || true
  tail -n 60 "${WORK_DIR}/n1.log" >&2 || true
}
trap 'l2_1_dump' ERR
python3 - "${WORK_DIR}/l2-c1.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by_name = {s["name"]: s for s in d["services"]}
c30 = by_name["eline-c30"]
flx = by_name["eline-flex"]
assert c30["state"] == "up" and c30["n_segs"] == 1 and c30["hdr_len"] == 54, c30
assert c30["segs"] == ["fd7e:7e00:7:f801::"], c30
assert flx["state"] == "up" and flx["n_segs"] == 1 and flx["hdr_len"] == 54, flx
assert flx["segs"] == ["fd7e:7e80:7:f802::"], flx
print("  [L2-1] /v1/l2 c=1 + Flex verified:", c30["segs"], flx["segs"])
PY
trap - ERR

# Real CE1 <-> CE2 data-plane traffic: ARP + ping + 128 KiB TCP (c=1) + VLAN 100 ping (Flex 128)
wait_ce_ping() {
  local dst="$1" label="$2"
  shift 2
  local attempt
  for attempt in $(seq 1 12); do
    if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.2 -W 1 "$@" "$dst" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL: CE1 -> CE2 ping ${dst} (${label}) failed after retries" >&2
  ip netns exec srv6-lab-l2-ce1 ping -c 3 -W 2 "$@" "$dst" >&2 || true
  http_get "http://127.0.0.1:19681/v1/l2" >&2 || true
  http_get "http://127.0.0.1:19687/v1/l2" >&2 || true
  ip -n srv6-lab-l2-n1 -6 route show table all >&2 || true
  ip -n srv6-lab-l2-n7 -6 route show table all >&2 || true
  return 1
}
wait_ce_ping 198.51.100.2 "c=1 port-mode"
wait_ce_ping 198.51.101.2 "Flex-Algo 128 VLAN 100"
# Gate W4 P1-6: Full-size 802.1Q VLAN 100 DF ping at CE1.100 IP MTU 1400 (1372 + 28 IP/ICMP = 1400 B;
# tagged Eth frame = 1418 B -> End.DX2 checks 1418 - 14 = 1404 <= AC MTU 1420).
wait_ce_ping 198.51.101.2 "Flex-Algo 128 VLAN 100 1400B DF" -M do -s 1372
ip netns exec srv6-lab-l2-ce2 python3 - <<'PY' &
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.2", 18090)); s.listen(1); s.settimeout(8)
c, _ = s.accept(); c.settimeout(8); got = 0
while True:
    b = c.recv(65536)
    if not b: break
    got += len(b)
c.close(); s.close()
assert got == 131072, f"short {got}"
PY
TCP_PID=$!
sleep 0.2
ip netns exec srv6-lab-l2-ce1 python3 - <<'PY'
import socket
c = socket.socket(); c.settimeout(8); c.connect(("198.51.100.2", 18090))
c.sendall(b"L" * 131072); c.shutdown(socket.SHUT_WR); c.close()
PY
wait "$TCP_PID"
echo "  PASS [L2-1]: c=1 port-mode E-Line (ARP+ICMP+128KiB TCP) and Flex-Algo 128 VLAN 100 (incl. full-size 1400 B DF VLAN ping) forwarding cleanly"

# 7b. Gate W4 P1-1: Apply-mode veerd restart on PE1 (seed_from_pinned_map + restart_hold): hitless for
# color 30, bounded loss for the Flex-Algo service.
echo "=== [L2-1b] Verifying hitless Apply-mode veerd restart on PE1 ==="
# A restarted PE1 has to re-learn PE2's EdgeAttr, which PE2 re-originates only every 30 s (or on a
# quantized-delay change). Restart right after PE2 sent one, so that every run takes the worst case.
# Both reasons are summed: a `quant` send restarts PE2's 30 s refresh period too.
edge_attr_sent() { # <metrics port>
  local out
  out="$(http_get "http://127.0.0.1:$1/metrics" 2>/dev/null)" || return 1
  awk '/^te_lsa_originations_total\{kind="edge_attr",reason="(refresh|quant)"\} / {n += $2; found = 1}
       END {if (!found) exit 1; print n}' <<<"$out"
}
attr_before="$(edge_attr_sent 19687)" || {
  echo "FAIL [L2-1b]: PE2 metrics lack te_lsa_originations_total{kind=\"edge_attr\"}" >&2
  exit 1
}
align_deadline=$((SECONDS + 35))
while true; do
  attr_now="$(edge_attr_sent 19687)" || attr_now="$attr_before"
  (( attr_now > attr_before )) && break
  if (( SECONDS >= align_deadline )); then
    echo "FAIL [L2-1b]: PE2 sent no EdgeAttr within 35 s (te_lsa_originations_total{kind=\"edge_attr\"} stayed at ${attr_before})" >&2
    http_get "http://127.0.0.1:19687/metrics" | grep '^te_lsa_' >&2 || true
    exit 1
  fi
  sleep 0.2
done

ip netns exec srv6-lab-l2-ce1 ping -c 15 -i 0.2 -W 1 198.51.100.2 > "${WORK_DIR}/restart-ping.txt" 2>&1 &
RPING_PID=$!
ip netns exec srv6-lab-l2-ce1 ping -c 40 -i 0.2 -W 1 198.51.101.2 > "${WORK_DIR}/restart-ping-flex.txt" 2>&1 &
RPING_FLEX_PID=$!
sleep 0.5
kill "${PIDS[0]}" 2>/dev/null || true
wait "${PIDS[0]}" 2>/dev/null || true
restart_ms="$(now_ms)"
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1-restart.log" 2>&1 &
PIDS[0]="$!"
restart_failed=0

# Restart grace: the previously installed Flex-Algo 128 route to PE2 must never leave the table.
# Sampled every 0.1 s for 3 s; without the grace the first tick withdraws it until PE1 re-learns it.
# Runs in the background so that the polling below starts at the restart too.
(
  for _ in $(seq 1 30); do
    table_1601="$(ip -n srv6-lab-l2-n1 -6 route show table 1601 2>/dev/null)" || table_1601=""
    grep -q '^fd7e:7e80:7::/48 ' <<<"$table_1601" ||
      echo "  missing $(( $(now_ms) - restart_ms )) ms after the restart"
    sleep 0.1
  done
) >"${WORK_DIR}/restart-route-gaps.txt" &
ROUTE_PID=$!

# Polled while the pings are still running, so that the 12 s budget counts from the restart itself.
reconverged=0
while (( $(now_ms) - restart_ms < 12000 )); do
  if out="$(http_get "http://127.0.0.1:19681/metrics" 2>/dev/null)"; then
    val="$(awk '/^te_l2_pw_state\{state="up"\}/ {print $2; exit}' <<<"$out")"
    if [[ -n "$val" && "$val" -ge 2 ]]; then
      reconverged=1
      break
    fi
  fi
  sleep 0.4
done
elapsed_ms=$(( $(now_ms) - restart_ms ))
if [[ "$reconverged" == "1" ]]; then
  echo "  PASS [L2-1b-flex-reconverge]: both services up on PE1 ${elapsed_ms} ms after the restart"
else
  restart_failed=1
  echo "FAIL [L2-1b-flex-reconverge]: PE1 did not have both services up ${elapsed_ms} ms after the restart (limit 12 s)" >&2
  echo "--- PE1 /v1/l2" >&2
  http_get "http://127.0.0.1:19681/v1/l2" >&2 || true
  echo "--- PE1 table 1601" >&2
  ip -n srv6-lab-l2-n1 -6 route show table 1601 >&2 || true
  echo "--- n1-restart.log (flex/WARN/ERROR lines, then tail)" >&2
  grep -nE "flex|Flex|WARN|ERROR" "${WORK_DIR}/n1-restart.log" | tail -n 120 >&2 || true
  tail -n 40 "${WORK_DIR}/n1-restart.log" >&2 || true
fi

if ! wait "$ROUTE_PID" || [[ -s "${WORK_DIR}/restart-route-gaps.txt" ]]; then
  restart_failed=1
  echo "FAIL [L2-1b-flex-route]: fd7e:7e80:7::/48 left PE1 table 1601 during the restart" >&2
  cat "${WORK_DIR}/restart-route-gaps.txt" >&2
else
  echo "  PASS [L2-1b-flex-route]: fd7e:7e80:7::/48 stayed in PE1 table 1601 across the restart"
fi

# ping exits non-zero when nothing comes back; the loss checks below report that.
wait "$RPING_PID" || true
wait "$RPING_FLEX_PID" || true
restart_ping_check() { # <ping output> <tag> <description> <max lost>
  python3 - "$@" <<'PY'
import re, sys
path, tag, desc, max_lost = sys.argv[1:]
txt = open(path).read()
m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", txt)
if not m:
    sys.exit(f"FAIL [{tag}]: unexpected ping output:\n{txt}")
tx, rx = int(m.group(1)), int(m.group(2))
if tx - rx > int(max_lost):
    sys.exit(f"FAIL [{tag}]: Apply-mode veerd restart dropped {desc} L2 frames ({rx}/{tx}, at most {max_lost} may be lost):\n{txt}")
print(f"  PASS [{tag}]: Apply-mode veerd restart, {desc}: {rx}/{tx} ICMP frames received ({tx - rx} lost, at most {max_lost})")
PY
}
restart_ping_check "${WORK_DIR}/restart-ping.txt" L2-1b "color-30" 0 || restart_failed=1
# VLAN 100 is not hitless: PE2, which did not restart, has no hold and encapsulates the replies. It
# loses its Flex route to node 1 from PE1's first new-epoch LSA, whose MTU is not verified yet
# (min_link_mtu 1480), until PE1 has verified it. PE1 probes MTU on every second tick: 1 s, or 3 s
# if the first probe is lost. At one ping per 0.2 s that is at most 15 of 40.
restart_ping_check "${WORK_DIR}/restart-ping-flex.txt" L2-1b-flex-bounded "Flex-Algo 128 VLAN 100" 15 || restart_failed=1
# A `quant` increment on PE2 during the window re-sends EdgeAttr early and can shorten the outage.
echo "  [L2-1b] PE2 EdgeAttr sends: ${attr_now} at the restart, $(edge_attr_sent 19687 || echo unknown) now"
[[ "$restart_failed" == "0" ]] || exit 1
wait_sbfd_armed 19681 25

# 7c. TCX audit runs in the AC's netns: a detach on ac1 is reported and clears on reattach.
echo "=== [L2-1c] Verifying TCX detach/reattach on PE1 ac1 is reflected in /v1/l2 ==="
wait_l2_state() {
  local port="$1" state="$2" reason="$3" timeout_s="$4" out=""
  local deadline=$((SECONDS + timeout_s))
  while (( SECONDS < deadline )); do
    out="$(http_get "http://127.0.0.1:${port}/v1/l2" 2>/dev/null)" || out=""
    if python3 - "$out" "$state" "$reason" <<'PY' 2>/dev/null
import json, sys
svcs = json.loads(sys.argv[1])["services"]
ok = len(svcs) == 2 and all(s["state"] == sys.argv[2] and s["reason"] == sys.argv[3] for s in svcs)
sys.exit(0 if ok else 1)
PY
    then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL [L2-1c]: port ${port} services did not reach ${state}/${reason}: ${out}" >&2
  nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net show >&2 || true
  tail -n 30 "${WORK_DIR}/n1-restart.log" >&2 || true
  return 1
}
nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net detach tcx_ingress dev ac1
wait_l2_state 19681 degraded tcx_detached 30
nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net attach tcx_ingress \
  pinned "${PIN1}/progs/te_l2_pw_encap" dev ac1
wait_l2_state 19681 up active 30
wait_ce_ping 198.51.100.2 "after TCX reattach"
echo "  PASS [L2-1c]: tcx_detached reported on detach and cleared on reattach"

# 8. Test max_frame drop counter (`te_l2_pw_dropped_max_frame_total`)
echo "=== [L2-2] Verifying in-program max_frame drop counter ==="
drop_before="$(http_get "http://127.0.0.1:19681/metrics" | awk '/^te_l2_pw_dropped_max_frame_total / {print $2; exit}')"
# Temporarily raise ac1/ce1 MTU to 1520 so a 1514 B customer frame enters te_l2_pw (> max_frame=1480)
ip -n srv6-lab-l2-n1 link set dev ac1 mtu 1520
ip -n srv6-lab-l2-ce1 link set dev ce1 mtu 1520
if ip netns exec srv6-lab-l2-ce1 ping -c 3 -i 0.2 -M do -s 1472 -W 1 198.51.100.2 >/dev/null 2>&1; then
  echo "FAIL [L2-2]: oversized 1514 B frame was not dropped by max_frame=1480" >&2
  exit 1
fi
ip -n srv6-lab-l2-ce1 link set dev ce1 mtu 1420
ip -n srv6-lab-l2-n1 link set dev ac1 mtu 1420
sleep 1.4
drop_after="$(http_get "http://127.0.0.1:19681/metrics" | awk '/^te_l2_pw_dropped_max_frame_total / {print $2; exit}')"
(( drop_after >= drop_before + 3 )) || {
  echo "FAIL [L2-2]: expected te_l2_pw_dropped_max_frame_total >= $((drop_before + 3)), got ${drop_after}" >&2
  exit 1
}
echo "  PASS [L2-2]: te_l2_pw_dropped_max_frame_total incremented ${drop_before} -> ${drop_after}"

# 9. Test parent S-BFD failover + c = 2 (6-hop, hdr_len = 78) follower update + bounded outage
echo "=== [L2-3] Hard-cutting direct 1<->7 link: parent failover -> follower 2PC c=2 (6-hop, hdr_len=78) ==="
# Run a 20 ms UDP probe stream CE1 -> CE2 while cutting 1<->7 to measure continuous outage window.
ip netns exec srv6-lab-l2-ce2 python3 - "${WORK_DIR}/failover-rx.txt" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.2", 18099))
s.settimeout(0.2)
t_end = time.monotonic() + 7.5
stamps = []
while time.monotonic() < t_end:
    try:
        data, _ = s.recvfrom(128)
        stamps.append((time.monotonic(), int(data.decode().strip())))
    except socket.timeout:
        pass
s.close()
with open(sys.argv[1], "w") as f:
    for ts, seq in stamps:
        f.write(f"{ts:.6f} {seq}\n")
PY
RX_PID=$!
sleep 0.2
ip netns exec srv6-lab-l2-ce1 python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
t0 = time.monotonic()
for seq in range(300): # 6.0 s at 20 ms interval (50 pps)
    s.sendto(f"{seq}\n".encode(), ("198.51.100.2", 18099))
    target = t0 + (seq + 1) * 0.020
    rem = target - time.monotonic()
    if rem > 0:
        time.sleep(rem)
s.close()
PY
TX_PID=$!

# Let steady traffic flow 1.0 s on c=1 direct link, then hard blackhole 1<->7 on PE2!
sleep 1.0
ip netns exec srv6-lab-l2-n7 nft -f - <<'EOF'
table inet l2_cut_direct {
  chain pre {
    type filter hook prerouting priority -150; policy accept;
    iifname "u7_1" drop
  }
  chain post {
    type filter hook postrouting priority 150; policy accept;
    oifname "u7_1" drop
  }
}
EOF
wait "$TX_PID"
wait "$RX_PID"

# Verify PE1 switched eline-c30 to c=2 (n_segs=2, hdr_len=78) via 6-hop [1,2,3,4,5,6,7]
http_get "http://127.0.0.1:19681/v1/l2" > "${WORK_DIR}/l2-c2.json"
if ! python3 - "${WORK_DIR}/l2-c2.json" "${WORK_DIR}/failover-rx.txt" <<'PY'; then
import json, sys
d = json.load(open(sys.argv[1]))
by_name = {s["name"]: s for s in d["services"]}
c30 = by_name["eline-c30"]
assert c30["state"] == "up" and c30["n_segs"] == 2 and c30["hdr_len"] == 78, c30
assert c30["segs"] == ["fd7e:7e00:2:3:4:5:6:0", "fd7e:7e00:7:f801::"], c30

rows = [line.split() for line in open(sys.argv[2]) if line.strip()]
assert len(rows) >= 200, f"too few packets received across failover: {len(rows)}"
seqs = [int(r[1]) for r in rows]
times = [float(r[0]) for r in rows]
# Ensure packets arrived both before cut (seq < 40) and after cut (seq > 240)
assert min(seqs) < 20 and max(seqs) > 250, (min(seqs), max(seqs))
max_gap_ms = max((times[i] - times[i-1]) * 1000.0 for i in range(1, len(times)))
# Loss bound: <= S-BFD timeout (160 ms) + 1 tick (1000 ms) = 1160 ms
assert max_gap_ms <= 1160.0, f"failover outage {max_gap_ms:.1f} ms exceeded S-BFD timeout + 1 tick (1160 ms)"
print(f"  PASS [L2-3]: c=2 6-hop carrier active {c30['segs']} (hdr_len=78), failover max_gap={max_gap_ms:.1f} ms, recv={len(rows)}/300")
PY
  echo "=== DEBUG L2-3 n1 /v1/paths ===" >&2
  http_get "http://127.0.0.1:19681/v1/paths" >&2 || true
  echo "=== DEBUG L2-3 n1 sbfd metrics ===" >&2
  http_get "http://127.0.0.1:19681/metrics" | grep '^te_sbfd_' >&2 || true
  echo "=== DEBUG L2-3 n7 nft ===" >&2
  ip netns exec srv6-lab-l2-n7 nft list ruleset >&2 || true
  echo "=== DEBUG L2-3 n1 /v1/graph ===" >&2
  http_get "http://127.0.0.1:19681/v1/graph" >&2 || true
  echo "=== DEBUG L2-3 n1.log tail ===" >&2
  tail -n 30 "${WORK_DIR}/n1.log" >&2 || true
  exit 1
fi

# Verify BOTH c=2 port-mode AND Flex-Algo 128 VLAN 100 still forward over the 6-hop path!
echo "  [L2-3b] Testing c=2 6-hop port-mode ICMP (198.51.100.2)..."
ip netns exec srv6-lab-l2-ce1 ping -c 3 -W 2 198.51.100.2 >/dev/null
echo "  [L2-3b] Waiting for Flex-Algo 128 6-hop reconvergence (198.51.101.2)..."
flex_ok=0
for _ in $(seq 1 24); do
  if ip netns exec srv6-lab-l2-ce1 ping -c 2 -W 1 198.51.101.2 >/dev/null 2>&1; then
    flex_ok=1
    break
  fi
  sleep 0.5
done
[[ "$flex_ok" == "1" ]] || {
  echo "FAIL [L2-3b]: Flex-Algo 128 VLAN 100 did not reconverge over 6-hop ring" >&2
  ip -n srv6-lab-l2-n1 -6 route show table 1601 >&2 || true
  ip -n srv6-lab-l2-n7 -6 route show table 1601 >&2 || true
  http_get "http://127.0.0.1:19681/v1/flex" >&2 || true
  http_get "http://127.0.0.1:19681/v1/l2" >&2 || true
  exit 1
}
echo "  PASS [L2-3b]: CE1 <-> CE2 ICMP verified over 6-hop c=2 AND 6-hop Flex-Algo 128"

# 10. Simulate diff check (`GET /v1/plan` l2_services: restore 1<->7 so Simulate proposes c=2 -> c=1 `update` with zero writes!)
echo "=== [L2-4] Verifying Simulate diff via /v1/plan ==="
kill "${PIDS[0]}" 2>/dev/null || true
wait "${PIDS[0]}" 2>/dev/null || true
ip netns exec srv6-lab-l2-n7 nft delete table inet l2_cut_direct 2>/dev/null || true
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --mode simulate >"${WORK_DIR}/n1-sim.log" 2>&1 &
PIDS[0]="$!"
sim_ok=0
for _ in $(seq 1 30); do
  if http_get "http://127.0.0.1:19681/v1/plan" > "${WORK_DIR}/plan-sim.json" 2>/dev/null; then
    if python3 - "${WORK_DIR}/plan-sim.json" <<'PY' 2>/dev/null; then
import json, sys
p = json.load(open(sys.argv[1]))
l2s = {e["service"]: e for e in p.get("l2_services", [])}
c30 = l2s.get("eline-c30", {})
assert p.get("execution_mode") == "simulate"
assert p.get("write_blocked_total") == 0
assert c30.get("action") == "update", c30
assert c30.get("old_segs") == ["fd7e:7e00:2:3:4:5:6:0", "fd7e:7e00:7:f801::"], c30
assert c30.get("new_segs") == ["fd7e:7e00:7:f801::"], c30
assert "eline-flex" in l2s
PY
      sim_ok=1
      break
    fi
  fi
  sleep 0.5
done
[[ "$sim_ok" == "1" ]] || {
  echo "FAIL [L2-4]: Simulate /v1/plan did not converge to expected c=2 -> c=1 update diff:" >&2
  cat "${WORK_DIR}/plan-sim.json" >&2 || true
  exit 1
}
python3 - "${WORK_DIR}/plan-sim.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
l2s = {e["service"]: e for e in p.get("l2_services", [])}
print("  PASS [L2-4]: Simulate /v1/plan l2_services verified:", [(k, v["action"], v["old_segs"], "->", v["new_segs"]) for k, v in l2s.items()])
PY

# 10b. Fault matrix (L2-M1..L2-M5). Runs after L2-4 so that L2-1..L2-4 see an undisturbed mesh;
# L2-5 then rolls back whatever the matrix leaves running.
stop_node() { # <node id>
  local p="${PIDS[$(($1 - 1))]:-}"
  if [[ -n "$p" ]]; then
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  fi
  PIDS[$(($1 - 1))]=""
}

start_node() { # <node id> <log tag> [config]
  "$VEERD_BIN" --config "${3:-${WORK_DIR}/n$1.toml}" >"${WORK_DIR}/n$1-$2.log" 2>&1 &
  PIDS[$(($1 - 1))]="$!"
}

l2_is() { # <metrics port> <name=state/reason>...  (the listed services must be all of them)
  local port="$1" body
  shift
  body="$(http_get "http://127.0.0.1:${port}/v1/l2" 2>/dev/null)" || return 1
  python3 - "$body" "$@" <<'PY'
import json, sys
got = {s["name"]: s for s in json.loads(sys.argv[1])["services"]}
want = dict(a.split("=", 1) for a in sys.argv[2:])
sys.exit(0 if set(got) == set(want) and all(f'{got[n]["state"]}/{got[n]["reason"]}' == w for n, w in want.items()) else 1)
PY
}

# Prints te_l2_pw_map as sorted "ifindex:vlan:drop|strip|fwd" tokens (flags: DROP=8, VLAN_STRIP=1).
map_entries() { # <pin root>
  python3 - "$1/maps/te_l2_pw_map" <<'PY'
import json, subprocess, sys
def raw(x):
    return bytes(int(h, 16) for h in x)
def num(b):
    return int.from_bytes(b, sys.byteorder)
rows = []
for e in json.loads(subprocess.check_output(["bpftool", "-j", "map", "dump", "pinned", sys.argv[1]])):
    key, val = e["key"], e["value"]
    if isinstance(key, dict):
        ifindex, vlan, flags = key["ifindex"], key["vlan"], val["flags"]
    else:
        k, v = raw(key), raw(val)
        ifindex, vlan, flags = num(k[0:4]), num(k[4:6]), num(v[4:6])
    rows.append(f"{ifindex}:{vlan}:{'drop' if flags & 8 else 'strip' if flags & 1 else 'fwd'}")
print(" ".join(sorted(rows)))
PY
}

map_is() { # <pin root> <token>...  (no tokens = empty map)
  local pin="$1" got want
  shift
  got="$(map_entries "$pin" 2>/dev/null)" || return 1
  want="$(python3 -c 'import sys; print(" ".join(sorted(sys.argv[1:])))' "$@")"
  [[ "$got" == "$want" ]]
}

v6_routes_199() { ip -n "srv6-lab-l2-$1" -6 route show table all proto 199; }

dx2_oif_is() { # <node ns suffix> <dst/len> <ac>
  local out
  out="$(v6_routes_199 "$1")" || return 1
  grep -F "$2 " <<<"$out" | grep -qF "action End.DX2 oif $3 "
}

routes_lack() { # <node ns suffix> <substring>
  local out
  out="$(v6_routes_199 "$1")" || return 1
  [[ "$out" != *"$2"* ]]
}

l2m_dump() {
  local x
  for x in 19681 19687; do
    echo "--- /v1/l2 on ${x}" >&2
    http_get "http://127.0.0.1:${x}/v1/l2" >&2 || true
  done
  echo "--- maps: PE1 [$(map_entries "$PIN1" 2>&1)] PE2 [$(map_entries "$PIN7" 2>&1)]" >&2
  for x in n1 n7; do
    echo "--- ${x}" >&2
    nsenter --net="/run/netns/srv6-lab-l2-${x}" bpftool net show >&2 || true
    ip -n "srv6-lab-l2-${x}" -o link show >&2 || true
    v6_routes_199 "$x" >&2 || true
    tail -n 30 "$(ls -t "${WORK_DIR}/${x}"*.log | head -n 1)" >&2 || true
  done
}

l2m0_dump() {
  echo "--- L2-M0 restarted PE1 /v1/graph" >&2
  http_get "http://127.0.0.1:19681/v1/graph" >&2 || true
  echo "--- L2-M0 restarted PE1 complete log" >&2
  if [[ -f "${WORK_DIR}/n1-m0.log" ]]; then
    cat "${WORK_DIR}/n1-m0.log" >&2 || true
  else
    latest_n1="$(ls -t "${WORK_DIR}"/n1*.log 2>/dev/null | head -n 1 || true)"
    [[ -n "$latest_n1" ]] && cat "$latest_n1" >&2 || true
  fi
}

expect() { # <tag> <description> <timeout_s> <command>...
  local tag="$1" desc="$2" deadline=$((SECONDS + $3))
  shift 3
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "FAIL [${tag}]: ${desc}" >&2
      if [[ "$tag" == "L2-M0" ]]; then
        l2m0_dump
      fi
      l2m_dump
      return 1
    fi
    sleep 0.5
  done
}

ac_ifindex() { # <node ns suffix> <iface>
  ip -n "srv6-lab-l2-$1" -o link show dev "$2" | awk -F: '{print $1}'
}

UP2=(eline-c30=up/active eline-flex=up/active)
UP3=("${UP2[@]}" eline-strip=up/active)

echo "=== [L2-M0] Restoring Apply mode on PE1 ==="
L2_M0_ACTIVE=1
stop_node 1
start_node 1 m0
expect L2-M0 "PE1 not up" 45 l2_is 19681 "${UP2[@]}"
expect L2-M0 "PE2 not up" 45 l2_is 19687 "${UP2[@]}"
wait_sbfd_armed 19681 25
wait_ce_ping 198.51.100.2 "L2-M0 port-mode"
L2_M0_ACTIVE=0

echo "=== [L2-M1] Reloading te_l2_pw_map under live traffic ==="
a1="$(ac_ifindex n1 ac1)"
ino_before="$(stat -c %i "${PIN1}/maps/te_l2_pw_map")"
ip netns exec srv6-lab-l2-ce2 python3 - "${WORK_DIR}/reload-rx.txt" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.2", 18098))
s.settimeout(0.2)
t_end = time.monotonic() + 7.5
with open(sys.argv[1], "w") as f:
    while time.monotonic() < t_end:
        try:
            data, _ = s.recvfrom(128)
            f.write(f"{time.monotonic():.6f} {int(data)}\n")
        except socket.timeout:
            pass
PY
RX_PID=$!
sleep 0.2
ip netns exec srv6-lab-l2-ce1 python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
t0 = time.monotonic()
for seq in range(300):  # 6 s at 50 pps
    try:
        s.sendto(str(seq).encode(), ("198.51.100.2", 18098))
    except OSError:
        pass
    time.sleep(max(0.0, t0 + (seq + 1) * 0.020 - time.monotonic()))
PY
TX_PID=$!
sleep 1.0
NETNS="srv6-lab-l2-n1" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN1" "$ATTACH_L2" ac1
wait "$TX_PID"
wait "$RX_PID"
ino_after="$(stat -c %i "${PIN1}/maps/te_l2_pw_map")"
[[ "$ino_before" != "$ino_after" ]] || { echo "FAIL [L2-M1]: map inode unchanged (${ino_after}); no reload happened" >&2; exit 1; }
# The reload itself may lose frames (program detached, then an empty map); only its length is bounded.
if ! python3 - "${WORK_DIR}/reload-rx.txt" <<'PY'; then
import sys
rows = [line.split() for line in open(sys.argv[1]) if line.strip()]
seqs = [int(r[1]) for r in rows]
times = [float(r[0]) for r in rows]
assert seqs and min(seqs) < 20 and max(seqs) >= 290, ("stream did not span the reload", len(seqs), seqs[:1], seqs[-1:])
gap_ms = max((b - a) * 1000.0 for a, b in zip(times, times[1:]))
assert gap_ms <= 3000.0, f"reload outage {gap_ms:.0f} ms > 3000 ms"
print(f"  [L2-M1] reload outage {gap_ms:.0f} ms, received {len(seqs)}/300")
PY
  echo "FAIL [L2-M1]: traffic did not recover after map reload" >&2
  l2m_dump
  exit 1
fi
expect L2-M1 "fresh map not repopulated" 15 map_is "$PIN1" "${a1}:0:fwd" "${a1}:100:fwd"
expect L2-M1 "PE1 not up after reload" 30 l2_is 19681 "${UP2[@]}"
echo "  PASS [L2-M1]: map reload repopulated by veerd and forwarding resumed"

echo "=== [L2-M2] Deleting and recreating PE1 AC ac1 ==="
ip -n srv6-lab-l2-n1 link del ac1
expect L2-M2 "PE1 did not report ac_iface_missing" 15 \
  l2_is 19681 eline-c30=down/ac_iface_missing eline-flex=down/ac_iface_missing
expect L2-M2 "keys of the deleted ifindex ${a1} not pruned" 15 map_is "$PIN1"
provision_ac 1 ac1 ce1
address_ce 1
a1_old="$a1"
a1="$(ac_ifindex n1 ac1)"
[[ "$a1" != "$a1_old" ]] || { echo "FAIL [L2-M2]: recreated ac1 reused ifindex ${a1}" >&2; exit 1; }
expect L2-M2 "recreated AC without TCX not reported tcx_detached" 25 \
  l2_is 19681 eline-c30=degraded/tcx_detached eline-flex=degraded/tcx_detached
expect L2-M2 "keys not rewritten at the new ifindex ${a1} only" 10 map_is "$PIN1" "${a1}:0:fwd" "${a1}:100:fwd"
# Reattach to the existing maps (no reload), so this exercises the new-ifindex path only.
nsenter --net=/run/netns/srv6-lab-l2-n1 ethtool -K ac1 gro off
nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net attach tcx_ingress pinned "${PIN1}/progs/te_l2_pw_encap" dev ac1
expect L2-M2 "PE1 not up after reattach" 30 l2_is 19681 "${UP2[@]}"
# PE1 withdraws CAP16_END_DX2 while it has no AC, so PE2 has to re-learn it before pinging.
expect L2-M2 "PE2 did not come back up" 45 l2_is 19687 "${UP2[@]}"
expect L2-M2 "End.DX2 f801 not reinstalled with oif ac1" 15 dx2_oif_is n1 "fd7e:7e00:1:f801::/64" ac1
expect L2-M2 "Flex End.DX2 f802 not reinstalled with oif ac1" 15 dx2_oif_is n1 "fd7e:7e80:1:f802::/64" ac1
wait_ce_ping 198.51.100.2 "L2-M2 port-mode after AC recreate"
wait_ce_ping 198.51.101.2 "L2-M2 Flex VLAN 100 after AC recreate"
echo "  PASS [L2-M2]: AC recreate (ifindex ${a1_old} -> ${a1}) pruned, re-keyed and forwarded"

echo "=== [L2-M3] Adding eline-strip: tagged VLAN 200 on PE1 handed off untagged on PE2 ==="
stop_node 1
stop_node 7
for ce in srv6-lab-l2-ce3 srv6-lab-l2-ce4; do
  ip netns del "$ce" 2>/dev/null || true
  ip netns add "$ce"
  ip -n "$ce" link set lo up
done
provision_ac 1 ac3 ce3
provision_ac 7 ac4 ce4
a2="$(ac_ifindex n7 ac2)"
a3="$(ac_ifindex n1 ac3)"
a4="$(ac_ifindex n7 ac4)"
# Kept out of the base configs: doctor #18 warns on vlan_strip and the suite asserts a clean pass.
strip_config() { # <node id> <egress> <ac> <vlan> <strip>
  cp "${WORK_DIR}/n$1.toml" "${WORK_DIR}/n$1-strip.toml"
  cat >> "${WORK_DIR}/n$1-strip.toml" <<EOF

[[l2_services]]
name = "eline-strip"
egress = $2
color = 30
ac_iface = "$3"
vlan = $4
vlan_strip = $5
local_dx2_func = 0xF803
remote_dx2_func = 0xF803
EOF
  chmod 600 "${WORK_DIR}/n$1-strip.toml"
  "$VEERD_BIN" --config "${WORK_DIR}/n$1-strip.toml" --check-config >/dev/null
}
strip_config 1 7 ac3 200 true
strip_config 7 1 ac4 0 false
NETNS="srv6-lab-l2-n1" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN1" "$ATTACH_L2" ac1 ac3
# An AC that a later run leaves out must not keep the old program and its unreferenced map.
NETNS="srv6-lab-l2-n1" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN1" "$ATTACH_L2" ac1
l2_hooks="$(nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net show)"
[[ "$l2_hooks" == *"ac1("* && "$l2_hooks" != *"ac3("* ]] || { echo "FAIL [L2-M3]: re-attach with ac1 only left: ${l2_hooks}" >&2; exit 1; }
NETNS="srv6-lab-l2-n1" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN1" "$ATTACH_L2" ac1 ac3
NETNS="srv6-lab-l2-n7" BPF_DIR="$BPF_DIR" PIN_ROOT="$PIN7" "$ATTACH_L2" ac2 ac4
start_node 1 m3 "${WORK_DIR}/n1-strip.toml"
start_node 7 m3 "${WORK_DIR}/n7-strip.toml"
expect L2-M3 "PE1 not up with eline-strip" 45 l2_is 19681 "${UP3[@]}"
expect L2-M3 "PE2 not up with eline-strip" 45 l2_is 19687 "${UP3[@]}"
# (ac3, 0) is the fail-closed sentinel of the VLAN-only AC.
expect L2-M3 "PE1 map lacks strip entry + untagged DROP sentinel" 10 \
  map_is "$PIN1" "${a1}:0:fwd" "${a1}:100:fwd" "${a3}:200:strip" "${a3}:0:drop"
expect L2-M3 "PE2 map wrong" 10 map_is "$PIN7" "${a2}:0:fwd" "${a2}:100:fwd" "${a4}:0:fwd"
expect L2-M3 "PE1 End.DX2 f803 missing" 15 dx2_oif_is n1 "fd7e:7e00:1:f803::/64" ac3
expect L2-M3 "PE2 End.DX2 f803 missing" 15 dx2_oif_is n7 "fd7e:7e00:7:f803::/64" ac4

# Sends one marked 0x88B5 broadcast from a CE and prints how it arrives: untagged | tagged:<vid> | none.
l2_frame() { # <tx ce> <rx ce> <tx vid, 0 = untagged> <marker>
  local out="${WORK_DIR}/frame-$4.txt" ready="${WORK_DIR}/frame-$4.ready" rx
  rm -f "$ready"
  ip netns exec "srv6-lab-l2-$2" python3 - "$2" "$4" "$ready" >"$out" <<'PY' &
import socket, struct, sys, time
ifname, marker, ready = sys.argv[1], sys.argv[2].encode(), sys.argv[3]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((ifname, 0))
s.setsockopt(263, 8, 1)  # SOL_PACKET, PACKET_AUXDATA: the received tag is carried out of band
open(ready, "w").close()
deadline = time.monotonic() + 3
result = "none"
while (left := deadline - time.monotonic()) > 0:
    s.settimeout(left)
    try:
        frame, anc, _, _ = s.recvmsg(2048, socket.CMSG_SPACE(20))
    except socket.timeout:
        break
    if marker not in frame:
        continue
    result = "untagged" if frame[12:14] == b"\x88\xb5" else "other"
    if frame[12:14] == b"\x81\x00":
        result = f"tagged:{int.from_bytes(frame[14:16], 'big') & 0xfff}"
    for level, kind, data in anc:
        if level == 263 and kind == 8:
            status, _, _, _, _, tci, _ = struct.unpack("IIIHHHH", data[:20])
            if status & 0x10:  # TP_STATUS_VLAN_VALID
                result = f"tagged:{tci & 0xfff}"
    break
print(result)
PY
  rx=$!
  for _ in $(seq 1 50); do
    [[ -e "$ready" ]] && break
    sleep 0.1
  done
  # Callers test this function's status, which turns errexit off in here: fail explicitly.
  ip netns exec "srv6-lab-l2-$1" python3 - "$1" "$3" "$4" <<'PY' || return 1
import socket, struct, sys, time
ifname, vid, marker = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
tag = struct.pack("!HH", 0x8100, vid) if vid else b""
frame = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x33" + tag + b"\x88\xb5" + marker + bytes(46)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((ifname, 0))
for _ in range(5):
    s.send(frame)
    time.sleep(0.1)
PY
  wait "$rx" || return 1
  cat "$out"
}
frame_is() { # <expected> <l2_frame args>...
  local want="$1" got
  shift
  got="$(l2_frame "$@")" || return 1
  [[ "$got" == "$want" ]] || { echo "  frame $1 -> $2 (tx vid $3): got '${got}', want '${want}'" >&2; return 1; }
}
expect L2-M3 "VLAN 200 frame from ce3 did not arrive untagged at ce4" 10 frame_is untagged ce3 ce4 200 m3-fwd
# Ingress-only strip (docs/l2-eline.md): the return path does not push VLAN 200 back.
expect L2-M3 "untagged return frame from ce4 did not arrive untagged at ce3" 10 frame_is untagged ce4 ce3 0 m3-rev
# ce4 alone cannot tell DROP from a pass into PE1's host stack. nft netdev ingress runs after TCX,
# so it counts only the frames te_l2_pw let through on ac3.
ip netns exec srv6-lab-l2-n1 nft -f - <<'EOF'
table netdev l2m3_host {
  chain ac3_ingress {
    type filter hook ingress device "ac3" priority 0; policy accept;
    ether type 0x88b5 counter
  }
}
EOF
ac3_host_frames() {
  ip netns exec srv6-lab-l2-n1 nft list chain netdev l2m3_host ac3_ingress \
    | awk '{for (i = 1; i < NF; i++) if ($i == "packets") {print $(i + 1); found = 1}} END {exit !found}'
}
frame_is none ce3 ce4 0 m3-sentinel || { echo "FAIL [L2-M3]: untagged frame on the VLAN-only AC ac3 was forwarded, or was not sent" >&2; l2m_dump; exit 1; }
host_frames="$(ac3_host_frames)"
[[ "$host_frames" == 0 ]] || { echo "FAIL [L2-M3]: ${host_frames} untagged frame(s) on ac3 passed TCX into PE1's host stack" >&2; l2m_dump; exit 1; }
# Positive control: without TCX the counter must move. ac3 stays detached; L2-M4 removes its service.
nsenter --net=/run/netns/srv6-lab-l2-n1 bpftool net detach tcx_ingress dev ac3
frame_is none ce3 ce4 0 m3-control || { echo "FAIL [L2-M3]: positive control frame was not sent, or reached ce4" >&2; l2m_dump; exit 1; }
host_frames="$(ac3_host_frames)"
(( host_frames > 0 )) || { echo "FAIL [L2-M3]: nft counter on ac3 never matched, so the DROP check proves nothing" >&2; l2m_dump; exit 1; }
ip netns exec srv6-lab-l2-n1 nft delete table netdev l2m3_host
echo "  PASS [L2-M3]: VLAN 200 stripped toward PE2, return untagged, untagged ingress on ac3 dropped"

echo "=== [L2-M4] Removing services: one, then all ==="
stop_node 1
stop_node 7
start_node 1 m4
start_node 7 m4
expect L2-M4 "stale PE1 keys of the removed service not pruned" 30 map_is "$PIN1" "${a1}:0:fwd" "${a1}:100:fwd"
expect L2-M4 "stale PE2 key of the removed service not pruned" 30 map_is "$PIN7" "${a2}:0:fwd" "${a2}:100:fwd"
expect L2-M4 "PE1 surviving services not up" 45 l2_is 19681 "${UP2[@]}"
expect L2-M4 "PE2 surviving services not up" 45 l2_is 19687 "${UP2[@]}"
expect L2-M4 "PE1 End.DX2 f803 not reaped" 30 routes_lack n1 ":f803::"
expect L2-M4 "PE2 End.DX2 f803 not reaped" 30 routes_lack n7 ":f803::"
wait_ce_ping 198.51.100.2 "L2-M4 surviving port-mode"
wait_ce_ping 198.51.101.2 "L2-M4 surviving Flex VLAN 100"
stop_node 1
sed '/^\[\[l2_services\]\]/,$d' "${WORK_DIR}/n1.toml" > "${WORK_DIR}/n1-nol2.toml"
chmod 600 "${WORK_DIR}/n1-nol2.toml"
"$VEERD_BIN" --config "${WORK_DIR}/n1-nol2.toml" --check-config >/dev/null
start_node 1 m4-nol2 "${WORK_DIR}/n1-nol2.toml"
expect L2-M4 "veerd without l2_services did not serve an empty /v1/l2" 30 l2_is 19681
expect L2-M4 "te_l2_pw_map not emptied after all services were removed" 20 map_is "$PIN1"
expect L2-M4 "End.DX2 routes remain after all services were removed" 30 routes_lack n1 "End.DX2"
stop_node 1
start_node 1 m4-restore
expect L2-M4 "PE1 not up after restoring services" 45 l2_is 19681 "${UP2[@]}"
expect L2-M4 "PE2 not up after restoring services" 45 l2_is 19687 "${UP2[@]}"
echo "  PASS [L2-M4]: removed services' keys and End.DX2 routes pruned, survivors forwarding"

echo "=== [L2-M5] Staggered boot: PE1 before its egress PE2 ==="
stop_daemons
# Rollback first: a seeded map would put PE1 in restart_hold and hide the cold-boot state. Every
# daemon restarts so that no node still advertises PE2's old CAP16_END_DX2.
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --rollback
"$VEERD_BIN" --config "${WORK_DIR}/n7.toml" --rollback
for i in 2 3 4 5 6 1; do
  start_node "$i" m5
done
cold_drop() {
  l2_is 19681 eline-c30=down/egress_no_end_dx2 eline-flex=down/egress_no_end_dx2 \
    && map_is "$PIN1" "${a1}:0:drop" "${a1}:100:drop"
}
expect L2-M5 "PE1 did not fail closed without its egress" 30 cold_drop
for _ in $(seq 1 5); do
  cold_drop || { echo "FAIL [L2-M5]: PE1 left the DROP state before PE2 started" >&2; l2m_dump; exit 1; }
  if ip netns exec srv6-lab-l2-ce1 ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then
    echo "FAIL [L2-M5]: CE1 -> CE2 forwarded while PE2 was down" >&2
    l2m_dump
    exit 1
  fi
done
start_node 7 m5
expect L2-M5 "PE1 not up after PE2 joined" 45 l2_is 19681 "${UP2[@]}"
expect L2-M5 "PE2 not up after joining late" 45 l2_is 19687 "${UP2[@]}"
wait_sbfd_armed 19681 25
wait_sbfd_armed 19687 25
wait_ce_ping 198.51.100.2 "L2-M5 port-mode after staggered boot"
wait_ce_ping 198.51.101.2 "L2-M5 Flex VLAN 100 after staggered boot"
echo "  PASS [L2-M5]: PE1 stayed DROP until PE2 advertised End.DX2, then both converged"

# 11. Rollback clears te_l2_pw_map AND End.DX2 routes + root netns byte-identical
echo "=== [L2-5] Verifying --rollback clears te_l2_pw_map and End.DX2 routes ==="
stop_daemons
# An owned MPLS label route as well: net/mpls takes a delete only in one exact form.
MPLS_CHECK=0
if [[ -e /proc/sys/net/mpls/platform_labels ]] || modprobe mpls_router 2>/dev/null; then
  ip netns exec srv6-lab-l2-n1 sysctl -qw net.mpls.platform_labels=4096
  ip -n srv6-lab-l2-n1 -f mpls route add 2024 proto 199 dev sr0
  [[ -n "$(ip -n srv6-lab-l2-n1 -f mpls route show)" ]]
  MPLS_CHECK=1
elif [[ "${REQUIRE_MPLS:-0}" == "1" ]]; then
  echo "FAIL [L2-5]: mpls_router unavailable and REQUIRE_MPLS=1" >&2
  exit 1
fi
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --rollback
"$VEERD_BIN" --config "${WORK_DIR}/n7.toml" --rollback
if [[ "$MPLS_CHECK" -eq 1 ]]; then
  rem="$(ip -n srv6-lab-l2-n1 -f mpls route show)"
  [[ -z "$rem" ]] || {
    echo "FAIL [L2-5]: residual MPLS label route after --rollback: ${rem}" >&2
    exit 1
  }
  echo "  PASS [L2-5]: --rollback removed the proto 199 MPLS label route"
else
  echo "  SKIP [L2-5]: mpls_router unavailable; MPLS label route rollback not checked"
  SKIPPED=1
fi

python3 - "${PIN1}/maps/te_l2_pw_map" "${PIN7}/maps/te_l2_pw_map" <<'PY'
import json, subprocess, sys
for mp in sys.argv[1:]:
    arr = json.loads(subprocess.check_output(["bpftool", "-j", "map", "dump", "pinned", mp]))
    assert len(arr) == 0, f"te_l2_pw_map {mp} not empty after rollback: {arr}"
print("  [rollback] both te_l2_pw_map instances empty (0 entries)")
PY
for ns in srv6-lab-l2-n1 srv6-lab-l2-n7; do
  rem="$(ip -n "$ns" -6 route show table all proto 199 | wc -l)"
  [[ "$rem" -eq 0 ]] || {
    echo "FAIL [L2-5]: residual proto 199 IPv6 routes in ${ns}:" >&2
    ip -n "$ns" -6 route show table all proto 199 >&2
    exit 1
  }
done
echo "  PASS [L2-5]: --rollback cleared te_l2_pw_map entries and End.DX2 routes cleanly"

# Clean up test namespaces and verify host root netns is byte-identical
for i in 1 2 3 4 5 6 7; do ip netns del "srv6-lab-l2-n${i}" 2>/dev/null || true; done
ip netns del "srv6-lab-l2-ce1" 2>/dev/null || true
ip netns del "srv6-lab-l2-ce2" 2>/dev/null || true
ip netns del "srv6-lab-l2-ce3" 2>/dev/null || true
ip netns del "srv6-lab-l2-ce4" 2>/dev/null || true
rm -rf "$PIN1" "$PIN7"
snapshot_root_netns "${WORK_DIR}/root-after.txt"
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"; then
  echo "FAIL: host root netns state changed during L2 E-Line T2 suite!" >&2
  exit 1
fi
echo "PASS: all Wave 4 T2 Route C L2 E-Line scenarios (c=1, Flex, max_frame, c=2 failover, Simulate, fault matrix M1-M5, --rollback, zero root-netns contamination) passed on $(uname -r) (${SKIPPED:-0} skipped)."
