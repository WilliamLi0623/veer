#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Same-veth L2 TCX encap (`te_l2_pw.bpf.o` + `End.DX2`) vs L3 SRv6 (`encap.red` + `End.DT4`)
# throughput benchmark (`docs/plans/v0.7.0.md` Section 4.3: L2 >= 90% of L3 pps).
#
# Runs strictly inside ephemeral `srv6-lab-b64-{tx,dut,rx}` namespaces on NUMA-0 cores
# (default TX=8, DUT=10, RX=12), verifies zero host root-netns contamination before/after,
# and writes `summary.json` + `summary.md` to `--out`. Both record the source commit and the
# hashes of the BPF object and bpftool (--git-commit or BENCH_GIT_COMMIT for a tree without .git).
#
# Usage:
#   sudo ./scripts/bench/bench-l2-tcx.sh --bpf-obj ebpf/te_l2_pw.bpf.o --out /tmp/bench-l2 --host-tag dual-xeon-k7.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BPF_OBJ="${BPF_OBJ:-ebpf/te_l2_pw.bpf.o}"
OUT_DIR=""
HOST_TAG="${HOST_TAG:-linux-host}"
TRIALS="${TRIALS:-3}"
DUR_S="${DUR_S:-4}"
CPU_TX="${CPU_TX:-8}"
CPU_DUT="${CPU_DUT:-10}"
CPU_RX="${CPU_RX:-12}"
GIT_COMMIT="${BENCH_GIT_COMMIT:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bpf-obj) BPF_OBJ="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --host-tag) HOST_TAG="$2"; shift 2 ;;
    --trials) TRIALS="$2"; shift 2 ;;
    --dur) DUR_S="$2"; shift 2 ;;
    --git-commit) GIT_COMMIT="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }
[[ -r "$BPF_OBJ" ]] || { echo "ERROR: BPF object not readable: $BPF_OBJ" >&2; exit 1; }
[[ -n "$OUT_DIR" ]] || { echo "ERROR: --out is required" >&2; exit 2; }
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel != 0; refusing to run" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d /tmp/veer-l2-bench.XXXXXX)"
PIN_DIR="/sys/fs/bpf/veer_l2_bench_$$"
chmod 700 "$WORK_DIR"
mkdir -p "$OUT_DIR"

# Preload modules before taking root-netns baseline snapshot.
modprobe pktgen 2>/dev/null || true
modprobe vrf 2>/dev/null || true

snapshot_root_netns() {
  local dst="$1"
  {
    echo "=== V4_ROUTES ==="
    ip -4 route show table all 2>/dev/null | sort
    echo "=== V6_ROUTES ==="
    ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== V4_RULES ==="
    ip -4 rule show 2>/dev/null | sort
    echo "=== V6_RULES ==="
    ip -6 rule show 2>/dev/null | sort
    echo "=== NFT ==="
    nft -s list ruleset 2>/dev/null || true
    echo "=== LWT_HOOKS ==="
    sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo "absent"
  } > "$dst"
}

cleanup() {
  set +e
  for ns in srv6-lab-b64-tx srv6-lab-b64-dut srv6-lab-b64-rx; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$PIN_DIR" "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

BPFTOOL_BIN="$(command -v bpftool)" || { echo "ERROR: bpftool not found" >&2; exit 1; }
PROVENANCE_BINARIES=(--binary "te_l2_pw_obj=${BPF_OBJ}" --binary "bpftool=${BPFTOOL_BIN}")
python3 "${REPO_ROOT}/bench/manifest.py" capture --repo-root "$REPO_ROOT" --git-commit "$GIT_COMMIT" \
  --require te_l2_pw_obj --require bpftool "${PROVENANCE_BINARIES[@]}" --out "${WORK_DIR}/provenance.json"

snapshot_root_netns "${WORK_DIR}/root-before.txt"

# Pick valid CPUs if host has fewer cores than default 8/10/12.
NCPU="$(nproc)"
if (( CPU_RX >= NCPU )); then
  CPU_TX=0
  CPU_DUT=$((NCPU > 1 ? 1 : 0))
  CPU_RX=$((NCPU > 2 ? 2 : CPU_DUT))
fi
RPS_DUT="$(printf '%x' $((1 << CPU_DUT)))"
RPS_RX="$(printf '%x' $((1 << CPU_RX)))"

setup_base_topo() {
  for ns in srv6-lab-b64-tx srv6-lab-b64-dut srv6-lab-b64-rx; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done
  ip -n srv6-lab-b64-tx link add vtx type veth peer name vdut_in netns srv6-lab-b64-dut
  ip -n srv6-lab-b64-dut link add vdut_out type veth peer name vrx netns srv6-lab-b64-rx

  ip -n srv6-lab-b64-tx link set vtx address 02:00:00:00:00:01 mtu 1500 up
  ip -n srv6-lab-b64-dut link set vdut_in address 02:00:00:00:00:02 mtu 1500 up
  ip -n srv6-lab-b64-dut link set vdut_out address 02:00:00:00:00:03 mtu 1600 up
  ip -n srv6-lab-b64-rx link set vrx address 02:00:00:00:00:04 mtu 1600 up

  ip netns exec srv6-lab-b64-dut sh -c "echo ${RPS_DUT} > /sys/class/net/vdut_in/queues/rx-0/rps_cpus" || true
  ip netns exec srv6-lab-b64-rx  sh -c "echo ${RPS_RX} > /sys/class/net/vrx/queues/rx-0/rps_cpus" || true

  for pair in "srv6-lab-b64-tx vtx" "srv6-lab-b64-dut vdut_in" "srv6-lab-b64-dut vdut_out" "srv6-lab-b64-rx vrx"; do
    set -- $pair
    ip netns exec "$1" ethtool -K "$2" gso off tso off gro off tx off rx off >/dev/null 2>&1 || true
  done

  for ns in srv6-lab-b64-dut srv6-lab-b64-rx; do
    ip netns exec "$ns" sysctl -qw \
      net.ipv6.conf.all.forwarding=1 \
      net.ipv6.conf.all.seg6_enabled=1 \
      net.ipv4.ip_forward=1 \
      net.ipv4.conf.all.rp_filter=0 \
      net.ipv4.conf.default.rp_filter=0 \
      net.vrf.strict_mode=1
  done

  ip -n srv6-lab-b64-dut link add sr0 type dummy
  ip -n srv6-lab-b64-dut link set sr0 address 02:56:45:45:52:01 mtu 1600 up
  ip netns exec srv6-lab-b64-dut sysctl -qw net.ipv6.conf.sr0.seg6_enabled=1 net.ipv6.conf.vdut_in.seg6_enabled=1 net.ipv6.conf.vdut_out.seg6_enabled=1
  ip -n srv6-lab-b64-dut -6 addr add fd7e:7e00:1::1/128 dev sr0 nodad
  ip -n srv6-lab-b64-dut -6 addr add fd7e:7e01:2::1/64 dev vdut_out nodad
  ip -n srv6-lab-b64-dut addr add 10.99.1.2/24 dev vdut_in
  ip -n srv6-lab-b64-dut sr tunsrc set fd7e:7e00:1::1
  ip -n srv6-lab-b64-dut -6 neigh replace fd7e:7e01:2::2 lladdr 02:00:00:00:00:04 nud permanent dev vdut_out
  ip -n srv6-lab-b64-dut -6 route replace fd7e:7e00:2::/48 via fd7e:7e01:2::2 dev vdut_out

  ip -n srv6-lab-b64-tx addr add 10.99.1.1/24 dev vtx

  ip -n srv6-lab-b64-rx -6 addr add fd7e:7e01:2::2/64 dev vrx nodad
  ip netns exec srv6-lab-b64-rx sysctl -qw net.ipv6.conf.vrx.seg6_enabled=1
  ip -n srv6-lab-b64-rx link add sr0 type dummy
  ip -n srv6-lab-b64-rx link set sr0 mtu 1600 up
  ip netns exec srv6-lab-b64-rx sysctl -qw net.ipv6.conf.sr0.seg6_enabled=1
  ip -n srv6-lab-b64-rx -6 addr add fd7e:7e00:2::1/128 dev sr0 nodad

  # RX egress sink (blackhole-free dummy sink counting delivered post-decap packets)
  ip -n srv6-lab-b64-rx link add sink0 type dummy
  ip -n srv6-lab-b64-rx link set sink0 mtu 1500 up
  ip -n srv6-lab-b64-rx link add vrf-rx type vrf table 1010
  ip -n srv6-lab-b64-rx link set vrf-rx up
  ip -n srv6-lab-b64-rx link set sink0 master vrf-rx
  ip -n srv6-lab-b64-rx route replace 10.99.4.0/24 dev sink0 table 1010
  ip -n srv6-lab-b64-rx neigh replace 10.99.4.1 lladdr 02:00:00:00:00:09 nud permanent dev sink0
  ip -n srv6-lab-b64-rx -6 route replace fd7e:7e00:2:d010::/64 encap seg6local action End.DT4 vrftable 1010 dev vrf-rx
  ip -n srv6-lab-b64-rx -6 route replace fd7e:7e00:2:f801::/64 encap seg6local action End.DX2 oif sink0 dev sr0
}

run_pktgen_ipv4() {
  local dur="$1"
  ip netns exec srv6-lab-b64-tx bash -s "$CPU_TX" "$dur" <<'PG'
set -euo pipefail
CPU="$1"; DUR="$2"
pg_ctrl="/proc/net/pktgen/pgctrl"
pg_th="/proc/net/pktgen/kpktgend_${CPU}"
pg_dev="/proc/net/pktgen/vtx@${CPU}"
echo "rem_device_all" > "$pg_th"
echo "add_device vtx@${CPU}" > "$pg_th"
echo "count 0" > "$pg_dev"
echo "clone_skb 0" > "$pg_dev"
echo "delay 0" > "$pg_dev"
echo "pkt_size 60" > "$pg_dev"
echo "dst_mac 02:00:00:00:00:02" > "$pg_dev"
echo "src_mac 02:00:00:00:00:01" > "$pg_dev"
echo "src_min 10.99.1.1" > "$pg_dev"
echo "src_max 10.99.1.1" > "$pg_dev"
echo "dst_min 10.99.4.1" > "$pg_dev"
echo "dst_max 10.99.4.1" > "$pg_dev"
echo "start" > "$pg_ctrl" &
PG_PID=$!
sleep "$DUR"
echo "stop" > "$pg_ctrl"
wait "$PG_PID" 2>/dev/null || true
grep -E 'Result:' "$pg_dev" 2>/dev/null || true
PG
}

read_sink_tx_pkts() {
  ip -n srv6-lab-b64-rx -s -j link show dev sink0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["tx"]["packets"])'
}

run_trials() {
  local label="$1"
  local vals=""
  run_pktgen_ipv4 2 >/dev/null
  sleep 0.3
  for i in $(seq 1 "$TRIALS"); do
    local s0 s1 pg_out parsed
    s0="$(read_sink_tx_pkts)"
    pg_out="$(run_pktgen_ipv4 "$DUR_S")"
    sleep 0.1
    s1="$(read_sink_tx_pkts)"
    local delivered=$((s1 - s0))
    if (( delivered <= 0 )); then
      echo "ERROR: [$label] trial $i delivered=0 packets to sink0" >&2
      exit 1
    fi
    parsed="$(python3 - "$delivered" "$pg_out" "$DUR_S" <<'PY'
import re, sys
rx, pg, dur = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
m = re.search(r'Result:\s+OK:\s+(\d+)\([^)]*\)\s+usec,\s+(\d+)', pg)
if m:
    dur_s = int(m.group(1)) / 1e6
    tx = int(m.group(2))
else:
    dur_s, tx = dur, rx
loss = max(0.0, (tx - rx) / tx * 100.0) if tx > 0 else 0.0
print(f"{rx / (dur_s * 1e6):.4f} {tx} {loss:.2f}")
PY
)"
    read -r mpps tx_pkts loss_pct <<< "$parsed"
    echo "  [$label] trial $i: tx=${tx_pkts} delivered=${delivered} loss=${loss_pct}% mpps=${mpps}"
    vals="${vals:+${vals},}${mpps}"
    sleep 0.4
  done
  printf '%s\n' "$vals" > "${WORK_DIR}/${label}.vals"
}

echo "=== L2 TCX vs L3 End.DT4 Same-Veth Benchmark (host=${HOST_TAG}, kernel=$(uname -r), CPUs=${CPU_TX}/${CPU_DUT}/${CPU_RX}) ==="

# 1) L3 Baseline: SRv6 encap.red -> End.DT4 -> sink0
setup_base_topo
ip -n srv6-lab-b64-dut route replace 10.99.4.0/24 encap seg6 mode encap.red segs fd7e:7e00:2:d010:: dev vdut_out
run_trials "l3_end_dt4"

# 2) L2 TCX: te_l2_pw.bpf.o (n_segs=1, hdr_len=54, redirect sr0 ingress) -> End.DX2 -> sink0
setup_base_topo
rm -rf "$PIN_DIR"
mkdir -p "${PIN_DIR}/progs" "${PIN_DIR}/maps"
bpftool prog loadall "$BPF_OBJ" "${PIN_DIR}/progs" type classifier pinmaps "${PIN_DIR}/maps"
AC_IDX="$(ip -n srv6-lab-b64-dut -o link show dev vdut_in | awk -F: '{print $1}' | tr -d ' ')"
SR_IDX="$(ip -n srv6-lab-b64-dut -o link show dev sr0 | awk -F: '{print $1}' | tr -d ' ')"
python3 - "$PIN_DIR" "$AC_IDX" "$SR_IDX" <<'PY'
import ipaddress, struct, subprocess, sys
pin_dir, ac_idx, sr_idx = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
# TeL2PwKeyV1: u32 ifindex, u16 vlan=0, u16 pad=0
key = struct.pack("<IHH", ac_idx, 0, 0)
# TeL2PwV1 (80 B, ebpf/include/te_l2_abi_v1.h):
# u32 abi_version=1, u16 flags=2 (TE_L2_FLAG_COUNTERS), u8 n_segs=1, u8 color=10,
# u16 hdr_len=54, u16 max_frame=1520, u32 oif_ifindex=sr_idx, u8 src6[16], u8 segs[3][16]
src6 = ipaddress.IPv6Address("fd7e:7e00:1::1").packed
seg0 = ipaddress.IPv6Address("fd7e:7e00:2:f801::").packed
val = struct.pack("<IHBBHHI", 1, 2, 1, 10, 54, 1520, sr_idx) + src6 + seg0 + bytes(32)
assert len(key) == 8 and len(val) == 80, (len(key), len(val))
cmd = ["bpftool", "map", "update", "pinned", f"{pin_dir}/maps/te_l2_pw_map",
       "key", "hex", *[f"{b:02x}" for b in key],
       "value", "hex", *[f"{b:02x}" for b in val]]
subprocess.check_call(cmd)
PY
nsenter --net=/run/netns/srv6-lab-b64-dut bpftool net attach tcx_ingress pinned "${PIN_DIR}/progs/te_l2_pw_encap" dev vdut_in
run_trials "l2_tcx_end_dx2"

# Tear down namespaces before root-netns contamination check.
for ns in srv6-lab-b64-tx srv6-lab-b64-dut srv6-lab-b64-rx; do
  ip netns del "$ns" 2>/dev/null || true
done
rm -rf "$PIN_DIR"
snapshot_root_netns "${WORK_DIR}/root-after.txt"
diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"
python3 "${REPO_ROOT}/bench/manifest.py" verify --manifest "${WORK_DIR}/provenance.json" "${PROVENANCE_BINARIES[@]}"

python3 - "$WORK_DIR" "$OUT_DIR" "$HOST_TAG" "$(uname -r)" "$(uname -m)" "$CPU_TX" "$CPU_DUT" "$CPU_RX" "$TRIALS" "$DUR_S" <<'PY'
import json, os, statistics, sys, time
wdir, out_dir, host_tag, kernel, arch, c_tx, c_dut, c_rx, trials, dur = sys.argv[1:11]
l3 = [float(x) for x in open(f"{wdir}/l3_end_dt4.vals").read().strip().split(",")]
l2 = [float(x) for x in open(f"{wdir}/l2_tcx_end_dx2.vals").read().strip().split(",")]
l3_med, l2_med = statistics.median(l3), statistics.median(l2)
ratio = l2_med / l3_med if l3_med > 0 else 0.0
passed = ratio >= 0.90
prov = json.load(open(f"{wdir}/provenance.json"))
commit = prov["git_commit"] + (" (dirty tree)" if prov["git_dirty"] else "")
if prov["git_commit_source"] == "override":
    commit += " (from --git-commit; tree not checked)"
obj_sha = prov["binaries"]["te_l2_pw_obj"]["sha256"]
bpftool = prov["binaries"]["bpftool"]
bpftool_ver = bpftool["version"].splitlines()[0]
summary = {
    **prov,
    "host_tag": host_tag,
    "kernel": kernel,
    "arch": arch,
    "cpus": {"tx": int(c_tx), "dut": int(c_dut), "rx": int(c_rx)},
    "trials": int(trials),
    "duration_s": int(dur),
    "root_netns_byte_identical": True,
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "l3_end_dt4": {
        "runs_mpps": [round(v, 4) for v in l3],
        "mean_mpps": round(statistics.mean(l3), 4),
        "median_mpps": round(l3_med, 4),
    },
    "l2_tcx_end_dx2": {
        "runs_mpps": [round(v, 4) for v in l2],
        "mean_mpps": round(statistics.mean(l2), 4),
        "median_mpps": round(l2_med, 4),
    },
    "l2_vs_l3_ratio_pct": round(ratio * 100.0, 2),
    "gate_ge_90_pct": passed,
}
open(os.path.join(out_dir, "summary.json"), "w").write(json.dumps(summary, indent=2) + "\n")
md = f"""# Route C L2 TCX vs L3 `End.DT4` Same-Veth Benchmark (`{host_tag}`)

- Kernel: `{kernel}` (`{arch}`)
- Git commit: `{commit}`
- `te_l2_pw` object sha256: `{obj_sha}`
- `{bpftool_ver}` sha256: `{bpftool['sha256']}`
- Isolated topology: `srv6-lab-b64-{{tx,dut,rx}}` (`pktgen.ko` 60 B IPv4 frames, CPUs TX={c_tx} / DUT={c_dut} / RX={c_rx}, {trials} trials x {dur} s after 2 s warmup)
- Root netns byte-identical before/after: `True`
- Gate (`L2 TCX >= 90% of L3 End.DT4`): **{"PASS" if passed else "FAIL"}** (**{summary['l2_vs_l3_ratio_pct']:.2f}%**)

| Path | Runs (Mpps) | Mean (Mpps) | Median (Mpps) | Ratio vs L3 |
| :--- | :--- | ---: | ---: | ---: |
| **L3 SRv6 `encap.red` + `End.DT4`** | `{summary['l3_end_dt4']['runs_mpps']}` | {summary['l3_end_dt4']['mean_mpps']:.4f} | **{summary['l3_end_dt4']['median_mpps']:.4f}** | 100.00% |
| **L2 TCX `te_l2_pw` (`c=1`) + `End.DX2`** | `{summary['l2_tcx_end_dx2']['runs_mpps']}` | {summary['l2_tcx_end_dx2']['mean_mpps']:.4f} | **{summary['l2_tcx_end_dx2']['median_mpps']:.4f}** | **{summary['l2_vs_l3_ratio_pct']:.2f}%** |
"""
open(os.path.join(out_dir, "summary.md"), "w").write(md)
print(md)
if not passed:
    sys.exit(1)
PY
echo "L2_TCX_VS_L3_BENCH = PASS"
