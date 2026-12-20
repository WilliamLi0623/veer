#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Isolated single-core 64 B benchmark on a Linux host (default NUMA-0 cores: TX=8, DUT=10, RX=12).
# Strictly isolated inside temporary netns `bench-s5-{tx,dut,rx}` on NUMA-0 cores:
#   TX = CPU 8, DUT = CPU 10, RX = CPU 12.
# NEVER touches netns: srv6-lab, existing host routing namespaces, Tailscale, vmbr0, or physical NICs.
# Restores original vm.nr_hugepages, stops VPP by PID, unloads pktgen, removes mktemp dir.
#
# Usage: ./bench-64b.sh [all|xdp-test-run|vpp-pg|kernel-veth|xdp-veth|vpp-veth]
set -euo pipefail

MODE="${1:-all}"
BPF_OBJ="${BPF_OBJ:-/usr/local/lib/veer-bench/te_xdp_bench.bpf.o}"
CTL_BIN="${CTL_BIN:-/usr/local/bin/te-ebpf-ctl-s5}"
PIN_DIR="/sys/fs/bpf/bench_s5"
OUT_DIR="${OUT_DIR:-/tmp/veer-bench}"
TRIALS="${TRIALS:-3}"
DUR_S="${DUR_S:-4}"
CPU_TX=8
CPU_DUT=10
CPU_RX=12

WORK_DIR="$(mktemp -d /tmp/veer-s5.XXXXXX)"
chmod 700 "$WORK_DIR"
ORIG_HUGEPAGES="$(sysctl -n vm.nr_hugepages)"
TOUCHED_HUGEPAGES=0
VPP_PID=""

stop_vpp() {
  if [[ -n "${VPP_PID:-}" ]]; then
    kill "$VPP_PID" 2>/dev/null || true
    sleep 0.4
    kill -9 "$VPP_PID" 2>/dev/null || true
    VPP_PID=""
  fi
  pkill -9 -f "${WORK_DIR}/vpp.conf" 2>/dev/null || true
  rm -f "${WORK_DIR}/cli.sock" /run/vpp/api.sock 2>/dev/null || true
}

cleanup() {
  set +e
  stop_vpp
  for ns in bench-s5-tx bench-s5-dut bench-s5-rx; do
    if [[ -e "/run/netns/${ns}" ]]; then
      ip netns del "$ns" 2>/dev/null || true
    fi
  done
  rm -rf "$PIN_DIR" "$WORK_DIR" 2>/dev/null || true
  if [[ "$TOUCHED_HUGEPAGES" == "1" ]]; then
    sysctl -q -w "vm.nr_hugepages=${ORIG_HUGEPAGES}" 2>/dev/null || true
  fi
  modprobe -r pktgen 2>/dev/null || true
}
trap cleanup EXIT

mkdir -p "$OUT_DIR"

if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: nf_hooks_lwtunnel != 0; refusing to run" >&2
  exit 1
fi

stats_py() {
  python3 - "$1" "$2" <<'PY'
import statistics, sys
label = sys.argv[1]
vals = [float(x) for x in sys.argv[2].split(",") if x.strip()]
m = statistics.mean(vals)
med = statistics.median(vals)
spread = ((max(vals) - min(vals)) / m * 100.0) if m > 0 else 0.0
print(f"RESULT {label}: runs={[round(v,4) for v in vals]} mean={m:.4f} median={med:.4f} spread={spread:.2f}%")
PY
}

read_cpu_stat() {
  python3 - "$CPU_TX" "$CPU_DUT" "$CPU_RX" <<'PY'
import sys
targets = {f"cpu{c}": c for c in sys.argv[1:]}
out = []
with open("/proc/stat") as f:
    for line in f:
        parts = line.split()
        if parts and parts[0] in targets:
            vals = [int(x) for x in parts[1:9]]
            idle = vals[3] + vals[4]
            total = sum(vals)
            out.append(f"{parts[0]}:{total}:{idle}")
print(" ".join(out))
PY
}

diff_cpu_stat() {
  python3 - "$1" "$2" <<'PY'
import sys
def parse(s):
    d = {}
    for tok in s.split():
        k, tot, idle = tok.split(":")
        d[k] = (int(tot), int(idle))
    return d
a, b = parse(sys.argv[1]), parse(sys.argv[2])
parts = []
for k in sorted(a, key=lambda x: int(x[3:])):
    dt = b[k][0] - a[k][0]
    di = b[k][1] - a[k][1]
    busy = ((dt - di) / dt * 100.0) if dt > 0 else 0.0
    parts.append(f"{k}={busy:.1f}%")
print(" ".join(parts))
PY
}

read_link_rx_pkts_bytes() {
  local ns="$1" dev="$2"
  ip -n "$ns" -s link show "$dev" | awk '/RX:/{getline; print $2, $1}'
}

setup_veth_topo() {
  for ns in bench-s5-tx bench-s5-dut bench-s5-rx; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done
  ip -n bench-s5-tx link add vtx type veth peer name vdut_in netns bench-s5-dut
  ip -n bench-s5-dut link add vdut_out type veth peer name vrx netns bench-s5-rx

  ip -n bench-s5-tx link set vtx address 02:00:00:00:00:01 up
  ip -n bench-s5-dut link set vdut_in address 02:00:00:00:00:02 up
  ip -n bench-s5-dut link set vdut_out address 02:00:00:00:00:03 up
  ip -n bench-s5-rx link set vrx address 02:00:00:00:00:04 up

  # Pin RPS on DUT ingress & RX ingress (note: native XDP on veth still runs in peer NAPI!)
  ip netns exec bench-s5-dut sh -c 'echo 400 > /sys/class/net/vdut_in/queues/rx-0/rps_cpus'
  ip netns exec bench-s5-rx  sh -c 'echo 1000 > /sys/class/net/vrx/queues/rx-0/rps_cpus'

  for pair in "bench-s5-tx vtx" "bench-s5-dut vdut_in" "bench-s5-dut vdut_out" "bench-s5-rx vrx"; do
    set -- $pair
    ip netns exec "$1" ethtool -K "$2" gso off tso off gro off tx off rx off >/dev/null 2>&1 || true
  done

  ip netns exec bench-s5-dut sysctl -q -w \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.vdut_in.seg6_enabled=1 \
    net.ipv6.conf.vdut_out.seg6_enabled=1 \
    net.ipv4.ip_forward=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0 \
    net.ipv4.conf.vdut_in.rp_filter=0
  ip -n bench-s5-dut addr add fd7e:7e00:1::1/128 dev lo 2>/dev/null || true
  ip -n bench-s5-dut addr add fd7e:7e01:1::2/64 dev vdut_in
  ip -n bench-s5-dut addr add fd7e:7e01:2::1/64 dev vdut_out
  ip -n bench-s5-dut addr add 10.99.1.2/24 dev vdut_in
  ip -n bench-s5-dut addr add 10.99.2.1/24 dev vdut_out
  ip -n bench-s5-dut sr tunsrc set fd7e:7e00:1::1
  ip -n bench-s5-dut -6 neigh replace fd7e:7e01:2::2 lladdr 02:00:00:00:00:04 nud permanent dev vdut_out
  ip -n bench-s5-dut -6 neigh replace fe80::4 lladdr 02:00:00:00:00:04 nud permanent dev vdut_out
  ip -n bench-s5-tx  addr add 10.99.1.1/24 dev vtx
  ip -n bench-s5-tx  addr add fd7e:7e01:1::1/64 dev vtx
  ip -n bench-s5-tx  -6 neigh replace fd7e:7e01:1::2 lladdr 02:00:00:00:00:02 nud permanent dev vtx
  ip -n bench-s5-rx  addr add fd7e:7e01:2::2/64 dev vrx

  rm -rf "$PIN_DIR"
  mkdir -p "${PIN_DIR}/progs" "${PIN_DIR}/maps"
  bpftool prog loadall "$BPF_OBJ" "${PIN_DIR}/progs" type xdp pinmaps "${PIN_DIR}/maps"
  nsenter --net=/run/netns/bench-s5-rx bpftool net attach xdp pinned "${PIN_DIR}/progs/xdp_rx_drop_count" dev vrx
}

run_pktgen_64b() {
  local mode="$1" # ipv6|encap|end
  local dst_ip="fd7e:7e00:4::1"
  [[ "$mode" == "end" ]] && dst_ip="fd7e:7e00:1:2:4:d010::"
  ip netns exec bench-s5-tx bash -s "$CPU_TX" "$DUR_S" "$mode" "$dst_ip" <<'PG'
set -euo pipefail
CPU="$1"; DUR="$2"; MODE="$3"; DST="$4"
pg_ctrl="/proc/net/pktgen/pgctrl"
pg_th="/proc/net/pktgen/kpktgend_${CPU}"
pg_dev="/proc/net/pktgen/vtx@${CPU}"
echo "rem_device_all" > "$pg_th"
echo "add_device vtx@${CPU}" > "$pg_th"
echo "count 0" > "$pg_dev"
echo "clone_skb 0" > "$pg_dev"
echo "delay 0" > "$pg_dev"
echo "dst_mac 02:00:00:00:00:02" > "$pg_dev"
echo "src_mac 02:00:00:00:00:01" > "$pg_dev"
if [[ "$MODE" == "encap" ]]; then
  echo "pkt_size 60" > "$pg_dev"
  echo "src_min 10.99.1.1" > "$pg_dev"
  echo "src_max 10.99.1.1" > "$pg_dev"
  echo "dst_min 10.99.4.1" > "$pg_dev"
  echo "dst_max 10.99.4.1" > "$pg_dev"
else
  echo "pkt_size 62" > "$pg_dev"
  echo "src6 fd7e:7e00:9::1" > "$pg_dev"
  echo "dst6 ${DST}" > "$pg_dev"
fi
echo "start" > "$pg_ctrl" &
PG_PID=$!
sleep "$DUR"
echo "stop" > "$pg_ctrl"
wait "$PG_PID" 2>/dev/null || true
grep -E 'Result:' "$pg_dev" 2>/dev/null || true
PG
}

read_stat_slot() {
  local slot="$1"
  bpftool -j map dump pinned "${PIN_DIR}/maps/xdp_bench_stats" | python3 -c "
import json, sys
def decode_le(v):
    if isinstance(v, int):
        return v
    return int.from_bytes(bytes(int(x, 16) for x in v), 'little')
slot = int(sys.argv[1])
for entry in json.load(sys.stdin):
    if decode_le(entry.get('key', 0)) == slot:
        if 'values' in entry:
            print(sum(decode_le(v['value']) for v in entry['values']))
        else:
            print(decode_le(entry.get('value', 0)))
        break
" "$slot"
}

populate_xdp_cfg() {
  bpftool map update pinned "${PIN_DIR}/maps/xdp_bench_cfg" key hex 00 00 00 00 value hex \
    02 00 00 00 00 04 02 00 00 00 00 03 \
    fd 7e 7e 00 00 01 00 00 00 00 00 00 00 00 00 01 \
    fd 7e 7e 00 00 02 00 04 d0 10 00 00 00 00 00 00
}

run_veth_series() {
  local label="$1" mode="$2" dut_slot="${3:-}"
  local vals=""
  local save_dur="$DUR_S"
  modprobe pktgen
  DUR_S=2 run_pktgen_64b "$mode" >/dev/null
  sleep 0.3
  for i in $(seq 1 "$TRIALS"); do
    local c0 c1 d0 d1 t0 t1 pg_out dut_info cpu0 cpu1 cpu_rep lp0 lp1 wire_info parsed
    c0="$(read_stat_slot 3)"
    d0=0
    [[ -n "$dut_slot" ]] && d0="$(read_stat_slot "$dut_slot")"
    lp0="$(read_link_rx_pkts_bytes bench-s5-dut vdut_in)"
    cpu0="$(read_cpu_stat)"
    t0="$(date +%s.%N)"
    pg_out="$(run_pktgen_64b "$mode")"
    t1="$(date +%s.%N)"
    cpu1="$(read_cpu_stat)"
    sleep 0.1
    c1="$(read_stat_slot 3)"
    lp1="$(read_link_rx_pkts_bytes bench-s5-dut vdut_in)"
    local rx_pkts=$((c1 - c0))
    if (( rx_pkts <= 0 )); then
      echo "ERROR: [$label] trial $i got rx_pkts=$rx_pkts (expected > 0)" >&2
      exit 1
    fi
    dut_info=""
    if [[ -n "$dut_slot" ]]; then
      d1="$(read_stat_slot "$dut_slot")"
      dut_info=" dut_pkts=$((d1 - d0))"
    fi
    cpu_rep=""
    if (( i == 1 )); then
      cpu_rep=" cpu_busy=[$(diff_cpu_stat "$cpu0" "$cpu1")]"
    fi
    wire_info="$(python3 - "$lp0" "$lp1" <<'PY'
import sys
p0, b0 = map(int, sys.argv[1].split())
p1, b1 = map(int, sys.argv[2].split())
dp, db = p1 - p0, b1 - b0
print(f"{db/dp:.1f}B" if dp > 0 else "n/a")
PY
)"
    parsed="$(python3 - "$rx_pkts" "$(python3 -c "print($t1-$t0)")" "$pg_out" <<'PY'
import re, sys
rx, wall, pg = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
m = re.search(r'Result:\s+OK:\s+(\d+)\([^)]*\)\s+usec,\s+(\d+)', pg)
if m:
    dur_s = int(m.group(1)) / 1e6
    tx = int(m.group(2))
    loss = max(0.0, (tx - rx) / tx * 100.0) if tx > 0 else 0.0
else:
    dur_s, tx, loss = wall, rx, 0.0
print(f"{rx / (dur_s * 1e6):.4f} {tx} {loss:.2f}")
PY
)"
    read -r mpps tx_pkts loss_pct <<< "$parsed"
    echo "  [$label] trial $i: tx_pkts=$tx_pkts rx_pkts=${rx_pkts} loss=${loss_pct}% wire_avg=${wire_info}${dut_info} mpps=${mpps}${cpu_rep}"
    vals="${vals:+${vals},}${mpps}"
    sleep 0.5
  done
  DUR_S="$save_dur"
  stats_py "$label" "$vals"
}

echo "=== VEER 64B BENCHMARK (CPU_TX=$CPU_TX CPU_DUT=$CPU_DUT CPU_RX=$CPU_RX TRIALS=$TRIALS DUR=${DUR_S}s) ==="
lscpu | grep -E 'Model name|CPU\(s\):' | head -n 2
lscpu -e=CPU,NODE,SOCKET,CORE | head -n 22
cat /sys/devices/system/cpu/cpu${CPU_DUT}/cpufreq/scaling_governor 2>/dev/null || true

# 1) Pure single-core XDP microbenchmark (no FIB lookup / no NIC driver)
if [[ "$MODE" == "all" || "$MODE" == "xdp-test-run" ]]; then
  echo "--- TIER 2: XDP MICROBENCHMARK (BPF_PROG_TEST_RUN, CPU $CPU_DUT, warmup=1000000, repeat=10000000, Instant timing) ---"
  rm -rf "$PIN_DIR"
  mkdir -p "${PIN_DIR}/progs" "${PIN_DIR}/maps"
  bpftool prog loadall "$BPF_OBJ" "${PIN_DIR}/progs" type xdp pinmaps "${PIN_DIR}/maps"
  populate_xdp_cfg
  for wl in ipv6 encap end; do
    prog="${PIN_DIR}/progs/xdp_tr_ipv6_fwd"
    slot=0
    [[ "$wl" == "encap" ]] && { prog="${PIN_DIR}/progs/xdp_tr_srv6_encap"; slot=1; }
    [[ "$wl" == "end" ]] && { prog="${PIN_DIR}/progs/xdp_tr_srv6_end"; slot=2; }
    taskset -c "$CPU_DUT" "$CTL_BIN" xdp-test-run --prog "$prog" --mode "$wl" --repeat 1000000 >/dev/null
    vals=""
    for i in $(seq 1 "$TRIALS"); do
      s0="$(read_stat_slot "$slot")"
      out="$(taskset -c "$CPU_DUT" "$CTL_BIN" xdp-test-run --prog "$prog" --mode "$wl" --repeat 10000000)"
      s1="$(read_stat_slot "$slot")"
      delta=$((s1 - s0))
      if (( delta != 10000000 )); then
        echo "ERROR: [xdp_test_run_${wl}] trial $i stats delta=$delta != 10000000" >&2
        exit 1
      fi
      mpps="$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(f'{d[\"mpps\"]:.4f}')" "$out")"
      echo "  [xdp_test_run_${wl}] trial $i: stats_delta=$delta $out"
      vals="${vals:+${vals},}${mpps}"
    done
    stats_py "xdp_test_run_${wl}_mpps" "$vals"
  done
fi

# 2) Tier 1 closed-loop virtual-wire harness: Linux Kernel 7.0.14
if [[ "$MODE" == "all" || "$MODE" == "kernel-veth" ]]; then
  echo "--- TIER 1: CLOSED-LOOP VIRTUAL-WIRE HARNESS (pktgen + veth; NOT decoupled DUT core) — LINUX KERNEL 7.0.14 ---"
  setup_veth_topo
  ip -n bench-s5-dut -6 route replace fd7e:7e00:4::/64 via fd7e:7e01:2::2 dev vdut_out
  run_veth_series "kernel_veth_ipv6_fwd_mpps" "ipv6"

  ip -n bench-s5-dut route replace 10.99.4.0/24 encap seg6 mode encap.red segs fd7e:7e00:2:4:d010:: dev vdut_out
  ip -n bench-s5-dut -6 route replace fd7e:7e00:2::/48 via fd7e:7e01:2::2 dev vdut_out
  run_veth_series "kernel_veth_srv6_encap_mpps" "encap"

  ip -n bench-s5-dut -6 route replace fd7e:7e00:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev vdut_out
  ip -n bench-s5-dut -6 route replace fd7e:7e00:2::/48 via fd7e:7e01:2::2 dev vdut_out
  run_veth_series "kernel_veth_srv6_end_mpps" "end"
fi

# 3) Tier 1 closed-loop virtual-wire harness: Native XDP redirect
if [[ "$MODE" == "all" || "$MODE" == "xdp-veth" ]]; then
  echo "--- TIER 1: CLOSED-LOOP VIRTUAL-WIRE HARNESS (pktgen + veth; NOT decoupled DUT core) — NATIVE XDP REDIRECT ---"
  setup_veth_topo
  out_idx="$(ip -n bench-s5-dut -o link show vdut_out | awk -F: '{print $1}' | tr -d ' ')"
  nsenter --net=/run/netns/bench-s5-dut bpftool map update pinned "${PIN_DIR}/maps/tx_port" key hex 00 00 00 00 value hex $(printf '%02x %02x %02x %02x' $((out_idx & 255)) $(((out_idx>>8) & 255)) $(((out_idx>>16) & 255)) $(((out_idx>>24) & 255)))
  populate_xdp_cfg

  for wl in ipv6 encap end; do
    prog="${PIN_DIR}/progs/xdp_ipv6_fwd"
    slot=0
    [[ "$wl" == "encap" ]] && { prog="${PIN_DIR}/progs/xdp_srv6_encap"; slot=1; }
    [[ "$wl" == "end" ]] && { prog="${PIN_DIR}/progs/xdp_srv6_end"; slot=2; }
    nsenter --net=/run/netns/bench-s5-dut bpftool net detach xdp dev vdut_in 2>/dev/null || true
    nsenter --net=/run/netns/bench-s5-dut bpftool net attach xdp pinned "$prog" dev vdut_in
    run_veth_series "xdp_veth_${wl}_mpps" "$wl" "$slot"
  done
fi

# 4) VPP 26.06 pure single-core packet-generator (worker 0 pinned to lcore 10)
if [[ "$MODE" == "all" || "$MODE" == "vpp-pg" ]]; then
  if command -v vpp >/dev/null 2>&1; then
    echo "--- TIER 2: VPP 26.06 PURE SINGLE-CORE pg0 (main=$CPU_RX worker=$CPU_DUT) ---"
    python3 - "$WORK_DIR" <<'PY'
import os, socket, struct, sys
wdir = sys.argv[1]
def ip_csum(hdr):
    s = sum(struct.unpack('!10H', hdr))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def write_pcap(path, frame):
    assert len(frame) == 64
    gh = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    ph = struct.pack('<IIII', 0, 0, 64, 64)
    with open(path, 'wb') as f:
        f.write(gh + ph + frame)

eth_v6 = bytes.fromhex('02000000000202000000000186dd')
eth_v4 = bytes.fromhex('0200000000020200000000010800')
s6 = socket.inet_pton(socket.AF_INET6, 'fd7e:7e00:9::1')
d6_fwd = socket.inet_pton(socket.AF_INET6, 'fd7e:7e00:4::1')
d6_end = socket.inet_pton(socket.AF_INET6, 'fd7e:7e00:1:2:4:d010::')
udp_v6 = struct.pack('!HHHH', 50000, 50001, 10, 0) + b'\x00\x00'
write_pcap(os.path.join(wdir, 'ipv6.pcap'), eth_v6 + struct.pack('!IHBB', 0x60000000, 10, 17, 64) + s6 + d6_fwd + udp_v6)
write_pcap(os.path.join(wdir, 'end.pcap'), eth_v6 + struct.pack('!IHBB', 0x60000000, 10, 17, 64) + s6 + d6_end + udp_v6)
s4 = socket.inet_aton('10.99.1.1'); d4 = socket.inet_aton('10.99.4.1')
hdr0 = struct.pack('!BBHHHBBH', 0x45, 0, 50, 0, 0, 64, 17, 0) + s4 + d4
hdr = struct.pack('!BBHHHBBH', 0x45, 0, 50, 0, 0, 64, 17, ip_csum(hdr0)) + s4 + d4
udp_v4 = struct.pack('!HHHH', 50000, 50001, 30, 0) + b'\x00' * 22
write_pcap(os.path.join(wdir, 'encap.pcap'), eth_v4 + hdr + udp_v4)
PY
    TOUCHED_HUGEPAGES=1
    sysctl -q -w "vm.nr_hugepages=$((ORIG_HUGEPAGES + 512))"
    mkdir -p /run/vpp
    cat > "${WORK_DIR}/vpp.conf" <<VPPCONF
unix {
  nodaemon
  cli-listen ${WORK_DIR}/cli.sock
  gid vpp
  poll-sleep-usec 0
}
cpu {
  main-core ${CPU_RX}
  corelist-workers ${CPU_DUT}
}
buffers {
  buffers-per-numa 16384
}
plugins {
  plugin dpdk_plugin.so { disable }
}
VPPCONF
    vpp -c "${WORK_DIR}/vpp.conf" >"${WORK_DIR}/vpp.log" 2>&1 &
    VPP_PID=$!
    for _ in $(seq 1 40); do
      [[ -S "${WORK_DIR}/cli.sock" ]] && break
      sleep 0.25
    done
    vppctl -s "${WORK_DIR}/cli.sock" "create packet-generator interface pg0" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "set interface mac address pg0 02:00:00:00:00:02" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "set interface state pg0 up" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address pg0 fd7e:7e01:1::2/64" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address pg0 10.99.1.2/24" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "ip route add fd7e:7e00:4::/64 via drop" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "ip route add fd7e:7e00:2::/48 via drop" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "set sr encaps source addr fd7e:7e00:1::1" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "sr policy add bsid fd7e:7e00:1::999 next fd7e:7e00:2:4:d010:: encap" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "sr steer l3 10.99.4.0/24 via bsid fd7e:7e00:1::999" >/dev/null
    vppctl -s "${WORK_DIR}/cli.sock" "sr localsid prefix fd7e:7e00:1::/48 behavior un 16" >/dev/null

    run_vpp_pg_wl() {
      local wl="$1" pcap="$2" expect_node="$3"
      local vals=""
      vppctl -s "${WORK_DIR}/cli.sock" "packet-generator new { name s5-${wl} limit 200000000 rate 0 size 64-64 worker 0 source pg0 node ethernet-input pcap ${pcap} }" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "packet-generator enable-stream s5-${wl}" >/dev/null
      sleep 1
      vppctl -s "${WORK_DIR}/cli.sock" "packet-generator disable-stream s5-${wl}" >/dev/null
      sleep 0.2
      for i in $(seq 1 "$TRIALS"); do
        vppctl -s "${WORK_DIR}/cli.sock" "clear runtime" >/dev/null
        vppctl -s "${WORK_DIR}/cli.sock" "clear errors" >/dev/null
        local t0 t1 rt_out err_out parsed mpps pkts en_pkts clocks
        t0="$(date +%s.%N)"
        vppctl -s "${WORK_DIR}/cli.sock" "packet-generator enable-stream s5-${wl}" >/dev/null
        sleep "$DUR_S"
        vppctl -s "${WORK_DIR}/cli.sock" "packet-generator disable-stream s5-${wl}" >/dev/null
        t1="$(date +%s.%N)"
        rt_out="$(vppctl -s "${WORK_DIR}/cli.sock" "show runtime")"
        err_out="$(vppctl -s "${WORK_DIR}/cli.sock" "show errors")"
        parsed="$(python3 - "$rt_out" "$err_out" "$expect_node" "$t0" "$t1" "$CPU_DUT" <<'PY'
import re, sys
rt, errs, enode, t0, t1, lcore = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
dur = t1 - t0
# Extract strictly Thread 1 vpp_wk_0 (lcore <CPU_DUT>) section!
m_sec = re.search(rf'Thread\s+1\s+vpp_wk_0\s+\(lcore\s+{re.escape(lcore)}\)(.*?)(?:Thread\s+\d+|$)', rt, re.S)
if not m_sec:
    print("ERR missing_worker_thread_lcore_" + lcore, file=sys.stderr)
    sys.exit(2)
sec = m_sec.group(1)
def parse_node(node):
    m = re.search(rf'^\s*{re.escape(node)}\s+\S+\s+\d+\s+(\d+)\s+\d+\s+(\S+)', sec, re.M)
    return (int(m.group(1)), m.group(2)) if m else (0, "-")
pg, pg_c = parse_node('pg-input')
ev, ev_c = parse_node(enode)
if pg <= 100000 or ev != pg:
    print(f"ERR pg_input={pg} {enode}={ev}", file=sys.stderr)
    sys.exit(3)
# Verify zero unexpected errors
for line in errs.splitlines():
    s = line.strip()
    if not s or s.startswith("Count"):
        continue
    if "blackholed packets" in s or "SR steered IPv6 packets" in s:
        continue
    print(f"ERR unexpected_vpp_error: {s}", file=sys.stderr)
    sys.exit(4)
# Collect per-node Packet-Clocks
clk_nodes = ['pg-input', 'ethernet-input', 'ip4-input', 'ip4-lookup', 'ip6-input', 'ip6-lookup', 'sr-pl-rewrite-encaps-v4', 'sr-localsid-un-perf']
clks = []
for n in clk_nodes:
    v, c = parse_node(n)
    if v > 0:
        clks.append(f"{n}={c}")
print(f"{pg} {ev} {dur:.4f} {pg / (dur * 1e6):.4f} {','.join(clks)}")
PY
)"
        read -r pkts en_pkts _dur mpps clocks <<< "$parsed"
        echo "  [vpp_pg_${wl}] trial $i: lcore=$CPU_DUT pg_pkts=$pkts ${expect_node}=$en_pkts dur=${_dur}s mpps=$mpps clocks=[$clocks]"
        vals="${vals:+${vals},}${mpps}"
      done
      vppctl -s "${WORK_DIR}/cli.sock" "packet-generator delete s5-${wl}" >/dev/null
      stats_py "vpp_pg_${wl}_mpps" "$vals"
    }
    run_vpp_pg_wl "ipv6_fwd"   "${WORK_DIR}/ipv6.pcap"  "ip6-lookup"
    run_vpp_pg_wl "srv6_encap" "${WORK_DIR}/encap.pcap" "sr-pl-rewrite-encaps-v4"
    run_vpp_pg_wl "srv6_end"   "${WORK_DIR}/end.pcap"   "sr-localsid-un-perf"
    stop_vpp
    sysctl -q -w "vm.nr_hugepages=${ORIG_HUGEPAGES}"
    TOUCHED_HUGEPAGES=0
  else
    echo "WARN: vpp not installed; skipping VPP pg0 benchmark"
  fi
fi

# 5) Tier 1 closed-loop virtual-wire harness: VPP 26.06 af_packet
if [[ "$MODE" == "all" || "$MODE" == "vpp-veth" ]]; then
  if command -v vpp >/dev/null 2>&1; then
    echo "--- TIER 1: CLOSED-LOOP VIRTUAL-WIRE HARNESS (pktgen + veth; NOT decoupled DUT core) — VPP 26.06 af_packet ---"
    setup_veth_topo
    ip -n bench-s5-dut addr flush dev vdut_in
    ip -n bench-s5-dut addr flush dev vdut_out
    ip netns exec bench-s5-dut sysctl -q -w \
      net.ipv6.conf.all.forwarding=0 \
      net.ipv6.conf.vdut_in.forwarding=0 \
      net.ipv6.conf.vdut_out.forwarding=0 \
      net.ipv4.ip_forward=0
    ip netns exec bench-s5-dut sh -c 'echo 0 > /sys/class/net/vdut_in/queues/rx-0/rps_cpus'
    TOUCHED_HUGEPAGES=1
    sysctl -q -w "vm.nr_hugepages=$((ORIG_HUGEPAGES + 512))"
    mkdir -p /run/vpp
    cat > "${WORK_DIR}/vpp.conf" <<VPPCONF
unix {
  nodaemon
  cli-listen ${WORK_DIR}/cli.sock
  gid vpp
  poll-sleep-usec 0
}
cpu {
  main-core ${CPU_RX}
  corelist-workers ${CPU_DUT}
}
buffers {
  buffers-per-numa 16384
}
plugins {
  plugin dpdk_plugin.so { disable }
}
VPPCONF
    run_vpp_veth_wl() {
      local label="$1" mode="$2" extra_cmds="$3"
      stop_vpp
      ip netns exec bench-s5-dut vpp -c "${WORK_DIR}/vpp.conf" >"${WORK_DIR}/vpp-${label}.log" 2>&1 &
      VPP_PID=$!
      for _ in $(seq 1 40); do
        [[ -S "${WORK_DIR}/cli.sock" ]] && break
        sleep 0.25
      done
      vppctl -s "${WORK_DIR}/cli.sock" "create host-interface name vdut_in hw-addr 02:00:00:00:00:02" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "create host-interface name vdut_out hw-addr 02:00:00:00:00:03" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface state host-vdut_in up" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface state host-vdut_out up" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address host-vdut_in fd7e:7e01:1::2/64" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address host-vdut_in 10.99.1.2/24" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address host-vdut_out fd7e:7e01:2::1/64" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set interface ip address host-vdut_out 10.99.2.1/24" >/dev/null
      vppctl -s "${WORK_DIR}/cli.sock" "set ip neighbor host-vdut_out fd7e:7e01:2::2 02:00:00:00:00:04 static" >/dev/null
      while IFS= read -r cmd; do
        [[ -z "$cmd" ]] && continue
        vppctl -s "${WORK_DIR}/cli.sock" "$cmd" >/dev/null
      done <<< "$extra_cmds"
      run_veth_series "$label" "$mode"
      stop_vpp
    }
    run_vpp_veth_wl "vpp_veth_ipv6_fwd_mpps" "ipv6" \
      "ip route add fd7e:7e00:4::/64 via fd7e:7e01:2::2 host-vdut_out"
    run_vpp_veth_wl "vpp_veth_srv6_encap_mpps" "encap" \
      "set sr encaps source addr fd7e:7e00:1::1
sr policy add bsid fd7e:7e00:1::999 next fd7e:7e00:2:4:d010:: encap
sr steer l3 10.99.4.0/24 via bsid fd7e:7e00:1::999
ip route add fd7e:7e00:2::/48 via fd7e:7e01:2::2 host-vdut_out"
    run_vpp_veth_wl "vpp_veth_srv6_end_mpps" "end" \
      "sr localsid prefix fd7e:7e00:1::/48 behavior un 16
ip route add fd7e:7e00:2::/48 via fd7e:7e01:2::2 host-vdut_out"
    sysctl -q -w "vm.nr_hugepages=${ORIG_HUGEPAGES}"
    TOUCHED_HUGEPAGES=0
  else
    echo "WARN: vpp not installed; skipping VPP veth benchmark"
  fi
fi

echo "=== VEER 64B BENCHMARK COMPLETE ==="
