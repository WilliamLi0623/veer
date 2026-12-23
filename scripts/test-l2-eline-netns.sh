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

ip link add ce1 type veth peer name ac1
ip link set ce1 netns srv6-lab-l2-ce1
ip link set ac1 netns srv6-lab-l2-n1
ip link add ce2 type veth peer name ac2
ip link set ce2 netns srv6-lab-l2-ce2
ip link set ac2 netns srv6-lab-l2-n7

# Pure-L2 ACs: addrgenmode none (zero IP addresses), MTU 1420 (<= 1480 - 14 - 4 for Flex + c=2)
ip -n srv6-lab-l2-n1 link set dev ac1 addrgenmode none mtu 1420 up
ip -n srv6-lab-l2-n7 link set dev ac2 addrgenmode none mtu 1420 up
ip -n srv6-lab-l2-ce1 link set dev ce1 mtu 1420 up
ip -n srv6-lab-l2-ce2 link set dev ce2 mtu 1420 up
ip netns exec srv6-lab-l2-ce1 ethtool -K ce1 tso off gso off 2>/dev/null || true
ip netns exec srv6-lab-l2-ce2 ethtool -K ce2 tso off gso off 2>/dev/null || true
ip -n srv6-lab-l2-ce1 addr add 198.51.100.1/24 dev ce1
ip -n srv6-lab-l2-ce2 addr add 198.51.100.2/24 dev ce2

# VLAN 100 subinterfaces for Flex-Algo 128 40 B L2 carrier
ip -n srv6-lab-l2-ce1 link add link ce1 name ce1.100 type vlan id 100
ip -n srv6-lab-l2-ce2 link add link ce2 name ce2.100 type vlan id 100
ip -n srv6-lab-l2-ce1 link set dev ce1.100 mtu 1400 up
ip -n srv6-lab-l2-ce2 link set dev ce2.100 mtu 1400 up
ip -n srv6-lab-l2-ce1 addr add 198.51.101.1/24 dev ce1.100
ip -n srv6-lab-l2-ce2 addr add 198.51.101.2/24 dev ce2.100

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

# 7b. Gate W4 P1-1: Verify Apply-mode veerd restart on PE1 is hitless (seed_from_pinned_map + restart_hold)
echo "=== [L2-1b] Verifying hitless Apply-mode veerd restart on PE1 ==="
ip netns exec srv6-lab-l2-ce1 ping -c 15 -i 0.2 -W 1 198.51.100.2 > "${WORK_DIR}/restart-ping.txt" 2>&1 &
RPING_PID=$!
sleep 0.5
kill "${PIDS[0]}" 2>/dev/null || true
wait "${PIDS[0]}" 2>/dev/null || true
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1-restart.log" 2>&1 &
PIDS[0]="$!"
wait "$RPING_PID"
python3 - "${WORK_DIR}/restart-ping.txt" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", txt)
assert m, f"unexpected ping output:\n{txt}"
tx, rx = int(m.group(1)), int(m.group(2))
assert rx == tx, f"Apply-mode veerd restart dropped L2 frames ({rx}/{tx}):\n{txt}"
print(f"  PASS [L2-1b]: Apply-mode veerd restart hitless ({rx}/{tx} ICMP frames received, 0 dropped)")
PY
wait_l2_up 19681 2 25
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

# 11. Rollback clears te_l2_pw_map AND End.DX2 routes + root netns byte-identical
echo "=== [L2-5] Verifying --rollback clears te_l2_pw_map and End.DX2 routes ==="
stop_daemons
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --rollback
"$VEERD_BIN" --config "${WORK_DIR}/n7.toml" --rollback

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
rm -rf "$PIN1" "$PIN7"
snapshot_root_netns "${WORK_DIR}/root-after.txt"
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"; then
  echo "FAIL: host root netns state changed during L2 E-Line T2 suite!" >&2
  exit 1
fi
echo "PASS: all Wave 4 T2 Route C L2 E-Line scenarios (c=1, Flex, max_frame, c=2 failover, Simulate, --rollback, zero root-netns contamination) passed on $(uname -r)."
