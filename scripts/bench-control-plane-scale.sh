#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Reproducible multi-node control-plane scalability benchmark harness (v0.5.0).
# Strictly isolated inside ephemeral srv6-lab-sc-* namespaces with zero root-netns mutation (G10).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="ci-smoke"
CELLS_CSV=""
OUT_DIR=""
VEERD_BIN="${VEERD_BIN:-${REPO_ROOT}/target/release/veerd}"
VEERD_V05_BIN="${VEERD_V05_BIN:-}"
VEERD_V06_BIN="${VEERD_V06_BIN:-}"
VEERCTL_BIN="${VEERCTL_BIN:-${REPO_ROOT}/target/release/veerctl}"
MATRIX_PATH="${REPO_ROOT}/bench/scale/matrix.toml"
HOST_TAG="linux-generic"
WARM_OVERRIDE=""
MEASURE_OVERRIDE=""
RUN_ASSERT=1
GIT_COMMIT="${BENCH_GIT_COMMIT:-}"

usage() {
  cat <<EOF
Usage: sudo $0 [OPTIONS]
  --mode <ci-smoke|612-smoke|standalone>  Matrix suite to run (default: ci-smoke)
  --cells <id1,id2,...>                   Explicit comma-separated cell IDs
  --out <dir>                             Output directory (required)
  --veerd <path>                          Path to veerd binary (default: \$VEERD_BIN)
  --veerd-v05 <path>                      Real v0.5.0 veerd binary; required by MX-N10 (standalone, v06-scale)
  --veerd-v06 <path>                      Real v0.6.0 veerd binary; required by MX-N10-v07 (standalone, v07-scale)
  --veerctl <path>                        Path to veerctl binary (default: \$VEERCTL_BIN)
  --host-tag <tag>                        Generic host label stored in manifest.json
  --warm-s <sec>                          Override warm-up duration
  --measure-s <sec>                       Override measurement duration
  --no-assert                             Skip analyze.py --assert gate verification
  --git-commit <40 hex>                   Source commit for a tree without .git (or \$BENCH_GIT_COMMIT)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --cells) CELLS_CSV="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --veerd) VEERD_BIN="$2"; shift 2 ;;
    --veerd-v05) VEERD_V05_BIN="$2"; shift 2 ;;
    --veerd-v06) VEERD_V06_BIN="$2"; shift 2 ;;
    --veerctl) VEERCTL_BIN="$2"; shift 2 ;;
    --host-tag) HOST_TAG="$2"; shift 2 ;;
    --warm-s) WARM_OVERRIDE="$2"; shift 2 ;;
    --measure-s) MEASURE_OVERRIDE="$2"; shift 2 ;;
    --no-assert) RUN_ASSERT=0; shift ;;
    --git-commit) GIT_COMMIT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$OUT_DIR" ]]; then
  echo "ERROR: --out <dir> is required" >&2
  exit 2
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root (netns + tc netem)" >&2
  exit 1
fi
for b in "$VEERD_BIN" "$VEERCTL_BIN"; do
  if [[ ! -x "$b" ]]; then
    echo "ERROR: binary not executable: $b" >&2
    exit 1
  fi
done
if [[ -n "$VEERD_V05_BIN" && ! -x "$VEERD_V05_BIN" ]]; then
  echo "ERROR: --veerd-v05 binary not executable: $VEERD_V05_BIN" >&2
  exit 1
fi
if [[ -n "$VEERD_V06_BIN" && ! -x "$VEERD_V06_BIN" ]]; then
  echo "ERROR: --veerd-v06 binary not executable: $VEERD_V06_BIN" >&2
  exit 1
fi
# Absolute: a bare name passes -x as ./name but would execute from PATH.
canonicalize_bins() {
  local var
  for var in VEERD_BIN VEERD_V05_BIN VEERD_V06_BIN VEERCTL_BIN; do
    if [[ -n "${!var}" ]]; then
      printf -v "$var" '%s' "$(realpath -- "${!var}")"
    fi
  done
}
canonicalize_bins
for cmd in ip tc python3 curl prlimit; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: missing required command '$cmd'" >&2; exit 1; }
done

# analyze.py aggregates every cell directory, so old ones would inherit the new manifest.
if [[ -e "${OUT_DIR}/cells" ]]; then
  echo "ERROR: ${OUT_DIR}/cells already exists; use a fresh --out directory" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
WORK_TMP="$(mktemp -d /tmp/veer-scale-work.XXXXXX)"
PIDS=()

snapshot_root_netns() {
  local dst="$1"
  {
    echo "=== IP_LINK ==="
    ip -o link show | awk -F': ' '{print $2}' | sort
    echo "=== IP4_ROUTE ==="
    ip -4 route show table all | sort
    echo "=== IP6_ROUTE ==="
    ip -6 route show table all | sed -E 's/ expires [0-9]+sec//g' | sort
    echo "=== IP4_RULE ==="
    ip -4 rule show | sort
    echo "=== IP6_RULE ==="
    ip -6 rule show | sort
    echo "=== NF_HOOKS ==="
    cat /proc/sys/net/netfilter/nf_hooks_lwtunnel 2>/dev/null || echo "absent"
  } > "$dst"
}

cleanup_cell() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    wait "$pid" 2>/dev/null || true
  done
  PIDS=()
  for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep '^srv6-lab-sc-'); do
    ip netns del "$ns" 2>/dev/null || true
  done
}

cleanup_all() {
  cleanup_cell
  rm -rf "$WORK_TMP"
}
trap cleanup_all EXIT

# Gate G10: Capture host root-netns snapshot BEFORE touching anything.
snapshot_root_netns "${WORK_TMP}/root-before.txt"

# Ensure no stale srv6-lab-sc-* namespaces remain from an aborted run.
cleanup_cell

# Parse selected cells from bench/scale/matrix.toml via Python (stdlib tomllib on 3.11+).
python3 - "$MATRIX_PATH" "$MODE" "$CELLS_CSV" "$WARM_OVERRIDE" "$MEASURE_OVERRIDE" "${WORK_TMP}/cells.json" <<'PY'
import json, sys, tomllib
matrix_path, mode, cells_csv, warm_ov, meas_ov, out_path = sys.argv[1:7]
data = tomllib.load(open(matrix_path, "rb"))
defs = data.get("defaults", {})
want_ids = [c.strip() for c in cells_csv.split(",") if c.strip()] if cells_csv else []
selected = []
for cell in data["cells"]:
    if want_ids:
        if cell["id"] not in want_ids:
            continue
    else:
        if mode not in cell.get("suite", []):
            continue
    merged = dict(defs)
    merged.update(cell)
    if warm_ov:
        merged["warm_s"] = int(warm_ov)
    if meas_ov:
        merged["measure_s"] = int(meas_ov)
    selected.append(merged)
if not selected:
    raise SystemExit(f"No cells matched mode={mode!r} cells={cells_csv!r}")
open(out_path, "w").write(json.dumps(selected, indent=2))
print(f"Selected {len(selected)} scale cell(s): " + ", ".join(c["id"] for c in selected))
PY

# Identify every input before creating any namespace; fails if a selected cell lacks a binary.
PROVENANCE_BINARIES=(--binary "veerd=${VEERD_BIN}" --binary "veerctl=${VEERCTL_BIN}")
if [[ -n "$VEERD_V05_BIN" ]]; then PROVENANCE_BINARIES+=(--binary "veerd_v05=${VEERD_V05_BIN}"); fi
if [[ -n "$VEERD_V06_BIN" ]]; then PROVENANCE_BINARIES+=(--binary "veerd_v06=${VEERD_V06_BIN}"); fi
python3 "${REPO_ROOT}/bench/manifest.py" capture --repo-root "$REPO_ROOT" --git-commit "$GIT_COMMIT" \
  --cells "${WORK_TMP}/cells.json" --matrix "$MATRIX_PATH" "${PROVENANCE_BINARIES[@]}" \
  --out "${WORK_TMP}/provenance.json"

# Write manifest.json (generic anonymized host metadata only, zero real hostnames/IPs).
python3 - "$OUT_DIR" "$HOST_TAG" "${WORK_TMP}/provenance.json" <<'PY'
import json, os, platform, sys, time
out_dir, host_tag, provenance_path = sys.argv[1:4]
cpu_model = "unknown"
try:
    for line in open("/proc/cpuinfo"):
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
except Exception:
    pass
manifest = {
    "host_tag": host_tag,
    "kernel": platform.release(),
    "arch": platform.machine(),
    "cpus": os.cpu_count(),
    "cpu_model": cpu_model,
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
manifest.update(json.load(open(provenance_path)))
open(os.path.join(out_dir, "manifest.json"), "w").write(json.dumps(manifest, indent=2) + "\n")
PY

read_link_stats_json() {
  local ns="$1" dev="$2"
  ip -n "$ns" -s -j link show dev "$dev" | python3 -c '
import json, sys
arr = json.load(sys.stdin)
st = arr[0]["stats64"]
tx, rx = st["tx"], st["rx"]
print(tx["bytes"], tx["packets"], rx["bytes"], rx["packets"], sep=",")
'
}

sum_all_ifaces_stats() {
  local ns="$1" prefix="$2"
  ip -n "$ns" -s -j link show | python3 -c '
import json, sys
pfx = sys.argv[1]
tb = tp = rb = rp = 0
for obj in json.load(sys.stdin):
    if obj.get("ifname", "").startswith(pfx):
        st = obj["stats64"]
        tb += st["tx"]["bytes"]
        tp += st["tx"]["packets"]
        rb += st["rx"]["bytes"]
        rp += st["rx"]["packets"]
print(tb, tp, rb, rp, sep=",")
' "$prefix"
}

run_cell() {
  local cell_json="$1"
  local cid topo n degree transports relay_mode loss_pct warm_s measure_s cut_s local_only rho lsa_min refresh_s lsa_ttl probe_ms mtu_s delay_ms id_mode wire_ep v05_n v06_n usid_mc wg_pq
  eval "$(python3 - "$cell_json" <<'PY'
import json, shlex, sys
c = json.loads(sys.argv[1])
keys = [
    ("cid", "id", ""), ("topo", "topology", ""), ("n", "nodes", 0), ("degree", "degree", 0),
    ("transports", "transports", 1),
    ("relay_mode", "relay_mode", "demand"), ("loss_pct", "loss_pct", 0.0), ("warm_s", "warm_s", 25),
    ("measure_s", "measure_s", 45), ("cut_s", "cut_duration_s", 0), ("local_only", "local_edges_only", False),
    ("rho", "relay_rho", 2), ("lsa_min", "lsa_min_interval_ms", 2000), ("refresh_s", "lsa_full_refresh_s", 4),
    ("lsa_ttl", "lsa_ttl_s", 10), ("probe_ms", "probe_interval_ms", 100), ("mtu_s", "mtu_interval_s", 60),
    ("delay_ms", "netem_delay_ms", 5), ("id_mode", "identity_mode", "off"), ("wire_ep", "wire_epoch", "v2"),
    ("v05_n", "v05_nodes", 0), ("v06_n", "v06_nodes", 0), ("usid_mc", "usid_max_containers", 0),
    ("wg_pq", "wg_pq_psk_enabled", False),
]
for var, k, default in keys:
    v = c.get(k, default)
    if isinstance(v, bool):
        v = "true" if v else "false"
    print(f"{var}={shlex.quote(str(v))}")
PY
)"

  echo "=== Running cell ${cid} (topo=${topo} N=${n} d=${degree:-full} T=${transports} mode=${relay_mode} id=${id_mode}/${wire_ep} loss=${loss_pct}% warm=${warm_s}s meas=${measure_s}s) ==="
  cleanup_cell

  local cdir="${OUT_DIR}/cells/${cid}"
  mkdir -p "${cdir}/raw"
  printf '%s\n' "$cell_json" > "${cdir}/cell.json"

  local psk
  psk="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  local cfg_dir="${WORK_TMP}/cfg_${cid}"
  mkdir -p "$cfg_dir"

  local v06_count=$((n - v05_n))
  local admin_pk=""
  if [[ "$id_mode" != "off" ]]; then
    local admin_out
    admin_out="$("$VEERCTL_BIN" mesh keygen --out "${cfg_dir}/admin.key")"
    admin_pk="$(printf '%s\n' "$admin_out" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
    {
      echo "generation = 1"
      echo 'admin_sig = ""'
      echo ""
    } > "${cfg_dir}/registry.unsigned.toml"
    for i in $(seq 1 "$n"); do
      local n_out n_pk role_str
      n_out="$("$VEERCTL_BIN" mesh keygen --out "${cfg_dir}/n${i}.key")"
      n_pk="$(printf '%s\n' "$n_out" | sed -n 's/^ed25519_pk = "\([0-9a-f]*\)"$/\1/p')"
      if (( i <= v06_count )); then
        role_str='["node"]'
      else
        role_str='["legacy-v2"]'
      fi
      cat >> "${cfg_dir}/registry.unsigned.toml" <<EOF
[[nodes]]
node_id = ${i}
ed25519_pk = "${n_pk}"
roles = ${role_str}
revoked = false

EOF
    done
    "$VEERCTL_BIN" mesh sign-registry \
      --admin-key "${cfg_dir}/admin.key" \
      --in "${cfg_dir}/registry.unsigned.toml" \
      --out "${cfg_dir}/registry.toml"
  fi

  # -------------------------------------------------------------------------
  # Build ephemeral isolated netns topology (ZERO root-netns mutation!)
  # -------------------------------------------------------------------------
  if [[ "$topo" == "hub" || "$topo" == "cut" || "$topo" == "mx-epoch" ]]; then
    ip netns add srv6-lab-sc-hub
    ip -n srv6-lab-sc-hub link set lo up
    ip -n srv6-lab-sc-hub link add br0 type bridge stp_state 0 mcast_snooping 0
    ip -n srv6-lab-sc-hub link set br0 mtu 1420 up

    for i in $(seq 1 "$n"); do
      local ns="srv6-lab-sc-n${i}"
      local mac
      mac="$(printf '02:56:00:00:00:%02x' "$i")"
      ip netns add "$ns"
      ip -n srv6-lab-sc-hub link add "vh${i}" type veth peer name lab0 netns "$ns"
      ip -n srv6-lab-sc-hub link set "vh${i}" master br0 mtu 1420 up
      ip -n "$ns" link set lo up
      ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.lab0.disable_ipv6=1
      ip -n "$ns" link set lab0 address "$mac" mtu 1420 up

      python3 - "$i" "$n" "$degree" <<'PY' | ip -n "$ns" -batch -
import sys
i, n, deg = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
if deg <= 0 or deg >= n - 1:
    peers = [j for j in range(1, n + 1) if j != i]
else:
    # Deterministic symmetric circulant regular graph (diameter <= 3 for N=100, d=10).
    base_offsets = [1, 2, 5, 17, 37, 11, 23, 31, 41, 47]
    half = deg // 2
    pset = set()
    for off in base_offsets[:half]:
        pset.add(((i - 1 + off) % n) + 1)
        pset.add(((i - 1 - off) % n) + 1)
    if deg % 2 == 1 and n % 2 == 0:
        pset.add(((i - 1 + n // 2) % n) + 1)
    pset.discard(i)
    peers = sorted(pset)
for j in peers:
    print(f"addr add 10.{i}.{j}.1/32 dev lab0")
print("route replace 10.0.0.0/8 dev lab0")
for j in peers:
    print(f"neigh replace 10.{j}.{i}.1 lladdr 02:56:00:00:00:{j:02x} dev lab0 nud permanent")
PY

      if [[ "$loss_pct" != "0" && "$loss_pct" != "0.0" ]]; then
        tc -n srv6-lab-sc-hub qdisc replace dev "vh${i}" root netem delay "${delay_ms}ms" loss "${loss_pct}%"
      else
        tc -n srv6-lab-sc-hub qdisc replace dev "vh${i}" root netem delay "${delay_ms}ms"
      fi
    done

    python3 - "$cfg_dir" "$n" "$degree" "$psk" "$relay_mode" "$rho" "$lsa_min" "$refresh_s" "$lsa_ttl" "$probe_ms" "$mtu_s" "$local_only" "$id_mode" "$wire_ep" "$admin_pk" "$v06_count" "$v06_n" "$usid_mc" <<'PY'
import os, sys
cfg_dir, n, deg, psk, relay_mode, rho, lsa_min, refresh_s, lsa_ttl, probe_ms, mtu_s, local_only, id_mode, wire_ep, admin_pk, v06_count, v06_n, usid_mc = sys.argv[1:19]
n = int(n)
deg = int(deg)
v06_count = int(v06_count)
v06_n = int(v06_n)
usid_mc = int(usid_mc)
v07_count = n - v06_n
def peers_for(i):
    if deg <= 0 or deg >= n - 1:
        return [j for j in range(1, n + 1) if j != i]
    base_offsets = [1, 2, 5, 17, 37, 11, 23, 31, 41, 47]
    half = deg // 2
    pset = set()
    for off in base_offsets[:half]:
        pset.add(((i - 1 + off) % n) + 1)
        pset.add(((i - 1 - off) % n) + 1)
    if deg % 2 == 1 and n % 2 == 0:
        pset.add(((i - 1 + n // 2) % n) + 1)
    pset.discard(i)
    return sorted(pset)
for i in range(1, n + 1):
    is_v06_node = (v06_n > 0 and i > v07_count)
    lines = [
        'execution_mode = "observe"',
        'default_backend = "srv6-usid"',
        'manage_fwmark_rules = false',
        'manage_locator_routes = false',
        f'prometheus_local_edges_only = {local_only}',
        f'lsa_full_refresh_s = {refresh_s}',
        f'lsa_min_interval_ms = {lsa_min}',
        f'relay_mode = "{relay_mode}"',
        f'relay_rho = {rho}',
    ]
    if usid_mc > 0 and not is_v06_node:
        lines.append(f'usid_max_containers = {usid_mc}')
    lines.append('')
    if id_mode != "off" and i <= v06_count:
        lines += [
            '[identity]',
            f'mode = "{id_mode}"',
            f'node_key_path = "{cfg_dir}/n{i}.key"',
            f'registry_path = "{cfg_dir}/registry.toml"',
        ]
        if not is_v06_node:
            lines.append(f'registry_state_path = "{cfg_dir}/n{i}.reg.gen"')
        lines += [
            f'mesh_admin_pk = "{admin_pk}"',
            f'wire_epoch = "{wire_ep}"',
            '',
        ]
    lines += [
        '[probe]',
        f'node_id = {i}',
        f'node_name = "n{i}"',
        f'netns = "srv6-lab-sc-n{i}"',
        'probe_port = 52010',
        f'metrics_bind = "127.0.0.1:{19300 + i}"',
        f'psk_hex = "{psk}"',
        f'probe_interval_ms = {probe_ms}',
        f'mtu_interval_s = {mtu_s}',
        f'lsa_ttl_s = {lsa_ttl}',
        f'max_nodes = {max(n, 4)}',
        'flood_evict_after_s = 3600',
        '',
    ]
    for j in peers_for(i):
        lines += [
            '[[probe.adjacencies]]',
            f'peer_id = {j}',
            f'peer_name = "n{j}"',
            'iface = "lab0"',
            f'local_addr = "10.{i}.{j}.1"',
            f'remote_addr = "10.{j}.{i}.1"',
            'remote_port = 52010',
            'configured_mtu = 1420',
            'capacity_mbps = 1000.0',
            '',
        ]
    p = os.path.join(cfg_dir, f"n{i}.toml")
    with open(p, "w") as f:
        f.write("\n".join(lines))
    os.chmod(p, 0o600)
PY

  elif [[ "$topo" == "per-pair" ]]; then
    for i in $(seq 1 "$n"); do
      local ns="srv6-lab-sc-n${i}"
      ip netns add "$ns"
      ip -n "$ns" link set lo up
      ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    done
    for i in $(seq 1 "$n"); do
      for j in $(seq $((i + 1)) "$n"); do
        for t in $(seq 1 "$transports"); do
          local ifa="pt${t}n${j}"
          local ifb="pt${t}n${i}"
          local ns_a="srv6-lab-sc-n${i}"
          local ns_b="srv6-lab-sc-n${j}"
          ip -n "$ns_a" link add "$ifa" type veth peer name "$ifb" netns "$ns_b"
          ip netns exec "$ns_a" sysctl -qw "net.ipv6.conf.${ifa}.disable_ipv6=1"
          ip netns exec "$ns_b" sysctl -qw "net.ipv6.conf.${ifb}.disable_ipv6=1"
          ip -n "$ns_a" link set "$ifa" mtu 1420 up
          ip -n "$ns_b" link set "$ifb" mtu 1420 up
          local oct1=$((10 + t * 10))
          ip -n "$ns_a" addr add "${oct1}.${i}.${j}.1/30" dev "$ifa"
          ip -n "$ns_b" addr add "${oct1}.${i}.${j}.2/30" dev "$ifb"
          local mac_a mac_b
          mac_a="$(ip -n "$ns_a" -o link show dev "$ifa" | awk '{for(k=1;k<=NF;k++) if($k=="link/ether") print $(k+1)}')"
          mac_b="$(ip -n "$ns_b" -o link show dev "$ifb" | awk '{for(k=1;k<=NF;k++) if($k=="link/ether") print $(k+1)}')"
          ip -n "$ns_a" neigh replace "${oct1}.${i}.${j}.2" lladdr "$mac_b" dev "$ifa" nud permanent
          ip -n "$ns_b" neigh replace "${oct1}.${i}.${j}.1" lladdr "$mac_a" dev "$ifb" nud permanent
          if [[ "$loss_pct" != "0" && "$loss_pct" != "0.0" ]]; then
            tc -n "$ns_a" qdisc replace dev "$ifa" root netem delay "${delay_ms}ms" loss "${loss_pct}%"
            tc -n "$ns_b" qdisc replace dev "$ifb" root netem delay "${delay_ms}ms" loss "${loss_pct}%"
          else
            tc -n "$ns_a" qdisc replace dev "$ifa" root netem delay "${delay_ms}ms"
            tc -n "$ns_b" qdisc replace dev "$ifb" root netem delay "${delay_ms}ms"
          fi
        done
      done
    done

    python3 - "$cfg_dir" "$n" "$transports" "$psk" "$relay_mode" "$rho" "$lsa_min" "$refresh_s" "$lsa_ttl" "$probe_ms" "$mtu_s" "$local_only" <<'PY'
import os, sys
cfg_dir, n, t_cnt, psk, relay_mode, rho, lsa_min, refresh_s, lsa_ttl, probe_ms, mtu_s, local_only = sys.argv[1:13]
n, t_cnt = int(n), int(t_cnt)
for i in range(1, n + 1):
    lines = [
        'execution_mode = "observe"',
        'default_backend = "srv6-usid"',
        'manage_fwmark_rules = false',
        'manage_locator_routes = false',
        f'prometheus_local_edges_only = {local_only}',
        f'lsa_full_refresh_s = {refresh_s}',
        f'lsa_min_interval_ms = {lsa_min}',
        f'relay_mode = "{relay_mode}"',
        f'relay_rho = {rho}',
        '',
        '[probe]',
        f'node_id = {i}',
        f'node_name = "n{i}"',
        f'netns = "srv6-lab-sc-n{i}"',
        'probe_port = 52010',
        f'metrics_bind = "127.0.0.1:{19300 + i}"',
        f'psk_hex = "{psk}"',
        f'probe_interval_ms = {probe_ms}',
        f'mtu_interval_s = {mtu_s}',
        f'lsa_ttl_s = {lsa_ttl}',
        f'max_nodes = {max(n, 4)}',
        'flood_evict_after_s = 3600',
        '',
    ]
    for j in range(1, n + 1):
        if i == j:
            continue
        lo, hi = (i, j) if i < j else (j, i)
        loc_host, rem_host = (1, 2) if i < j else (2, 1)
        lines += [
            '[[probe.adjacencies]]',
            f'peer_id = {j}',
            f'peer_name = "n{j}"',
            f'iface = "pt1n{j}"',
            f'local_addr = "20.{lo}.{hi}.{loc_host}"',
            f'remote_addr = "20.{lo}.{hi}.{rem_host}"',
            'remote_port = 52010',
            'configured_mtu = 1420',
            'capacity_mbps = 1000.0',
            'transport_mode = "per-direction"',
            'underlay = "ipv4"',
            '',
        ]
        for t in range(2, t_cnt + 1):
            oct1 = 10 + t * 10
            lines += [
                '[[probe.adjacencies.transports]]',
                f'id = {t}',
                f'name = "t{t}"',
                f'iface = "pt{t}n{j}"',
                f'local_addr = "{oct1}.{lo}.{hi}.{loc_host}"',
                f'remote_addr = "{oct1}.{lo}.{hi}.{rem_host}"',
                'remote_port = 52010',
                'configured_mtu = 1420',
                'underlay = "ipv4"',
                '',
            ]
    p = os.path.join(cfg_dir, f"n{i}.toml")
    with open(p, "w") as f:
        f.write("\n".join(lines))
    os.chmod(p, 0o600)
PY

  elif [[ "$topo" == "wireguard" ]]; then
    command -v wg >/dev/null 2>&1 || { echo "ERROR: wireguard-tools (wg) required for wireguard cell" >&2; exit 1; }
    ip netns add srv6-lab-sc-hub
    ip -n srv6-lab-sc-hub link set lo up
    ip -n srv6-lab-sc-hub link add br0 type bridge stp_state 0 mcast_snooping 0
    ip -n srv6-lab-sc-hub link set br0 mtu 1500 up

    declare -a WG_PRIV WG_PUB
    for i in $(seq 1 "$n"); do
      WG_PRIV[$i]="$(wg genkey)"
      WG_PUB[$i]="$(printf '%s' "${WG_PRIV[$i]}" | wg pubkey)"
      local ns="srv6-lab-sc-n${i}"
      local mac
      mac="$(printf '02:56:00:00:01:%02x' "$i")"
      ip netns add "$ns"
      ip -n srv6-lab-sc-hub link add "vh${i}" type veth peer name u0 netns "$ns"
      ip -n srv6-lab-sc-hub link set "vh${i}" master br0 mtu 1500 up
      ip -n "$ns" link set lo up
      ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.u0.disable_ipv6=1
      if [[ "$wg_pq" == "true" ]]; then
        ip -n "$ns" link add sr0 type dummy
        ip -n "$ns" link set sr0 up
      fi
      ip -n "$ns" link set u0 address "$mac" mtu 1500 up
      ip -n "$ns" addr add "172.30.0.${i}/24" dev u0
      tc -n srv6-lab-sc-hub qdisc replace dev "vh${i}" root netem delay "${delay_ms}ms"
    done
    for i in $(seq 1 "$n"); do
      local ns="srv6-lab-sc-n${i}"
      for j in $(seq 1 "$n"); do
        [[ "$i" -eq "$j" ]] && continue
        ip -n "$ns" neigh replace "172.30.0.${j}" lladdr "$(printf '02:56:00:00:01:%02x' "$j")" dev u0 nud permanent
        local lo hi loc_h rem_h port_i port_j
        if (( i < j )); then lo=$i; hi=$j; loc_h=1; rem_h=2; else lo=$j; hi=$i; loc_h=2; rem_h=1; fi
        port_i=$((53000 + i * 100 + j))
        port_j=$((53000 + j * 100 + i))
        # Create wireguard device INSIDE $ns so its underlay UDP socket binds inside $ns!
        ip netns exec "$ns" ip link add "wgn${j}" type wireguard
        ip netns exec "$ns" sysctl -qw "net.ipv6.conf.wgn${j}.disable_ipv6=1"
        printf '%s\n' "${WG_PRIV[$i]}" | ip netns exec "$ns" wg set "wgn${j}" \
          listen-port "$port_i" private-key /dev/stdin \
          peer "${WG_PUB[$j]}" endpoint "172.30.0.${j}:${port_j}" allowed-ips "10.0.0.0/8" persistent-keepalive 0
        ip -n "$ns" addr add "10.${lo}.${hi}.${loc_h}/30" dev "wgn${j}"
        ip -n "$ns" link set "wgn${j}" mtu 1420 up
      done
    done
    # Deterministically warm all N*(N-1)/2 WireGuard handshakes from i < j before veerd starts
    # to avoid simultaneous-initiation handshake races at t=0. `veer-pqk/1` sees `last_hs_tv_sec`
    # advance from None -> Some(tv_sec) on its first tick and immediately commits rotation #1.
    for i in $(seq 1 "$n"); do
      for j in $(seq $((i + 1)) "$n"); do
        for _try in 1 2 3; do
          ip netns exec "srv6-lab-sc-n${i}" ping -c 1 -W 1 "10.${i}.${j}.2" >/dev/null 2>&1 && break || true
        done
      done
    done
    local wg_pubs_csv=""
    for i in $(seq 1 "$n"); do
      wg_pubs_csv="${wg_pubs_csv:+${wg_pubs_csv},}${WG_PUB[$i]}"
    done
    python3 - "$cfg_dir" "$n" "$psk" "$relay_mode" "$rho" "$lsa_min" "$refresh_s" "$lsa_ttl" "$probe_ms" "$mtu_s" "$id_mode" "$wire_ep" "$admin_pk" "$wg_pq" "$wg_pubs_csv" <<'PY'
import os, sys
cfg_dir, n, psk, relay_mode, rho, lsa_min, refresh_s, lsa_ttl, probe_ms, mtu_s, id_mode, wire_ep, admin_pk, wg_pq, wg_pubs_csv = sys.argv[1:16]
n = int(n)
pq_on = (wg_pq == "true")
wg_pubs = wg_pubs_csv.split(",") if wg_pubs_csv else []
for i in range(1, n + 1):
    exec_mode = "apply" if pq_on else "observe"
    lines = [
        f'execution_mode = "{exec_mode}"',
        'default_backend = "srv6-usid"',
        'manage_fwmark_rules = false',
        'manage_locator_routes = false',
        f'lsa_full_refresh_s = {refresh_s}',
        f'lsa_min_interval_ms = {lsa_min}',
        f'relay_mode = "{relay_mode}"',
        f'relay_rho = {rho}',
    ]
    if pq_on:
        lines += [
            'wg_write_enabled = true',
            'wg_pq_psk_enabled = true',
            'wg_pq_port = 52040',
        ]
    lines.append('')
    if id_mode != "off":
        lines += [
            '[identity]',
            f'mode = "{id_mode}"',
            f'node_key_path = "{cfg_dir}/n{i}.key"',
            f'registry_path = "{cfg_dir}/registry.toml"',
            f'registry_state_path = "{cfg_dir}/n{i}.reg.gen"',
            f'mesh_admin_pk = "{admin_pk}"',
            f'wire_epoch = "{wire_ep}"',
            '',
        ]
    lines += [
        '[probe]',
        f'node_id = {i}',
        f'node_name = "n{i}"',
        f'netns = "srv6-lab-sc-n{i}"',
        'probe_port = 52010',
        f'metrics_bind = "127.0.0.1:{19300 + i}"',
        f'psk_hex = "{psk}"',
        f'probe_interval_ms = {probe_ms}',
        f'mtu_interval_s = {mtu_s}',
        f'lsa_ttl_s = {lsa_ttl}',
        f'max_nodes = {max(n, 4)}',
        'flood_evict_after_s = 3600',
        '',
    ]
    for j in range(1, n + 1):
        if i == j:
            continue
        lo, hi = (i, j) if i < j else (j, i)
        loc_h, rem_h = (1, 2) if i < j else (2, 1)
        lines += [
            '[[probe.adjacencies]]',
            f'peer_id = {j}',
            f'peer_name = "n{j}"',
            f'iface = "wgn{j}"',
            f'local_addr = "10.{lo}.{hi}.{loc_h}"',
            f'remote_addr = "10.{lo}.{hi}.{rem_h}"',
            'remote_port = 52010',
            'configured_mtu = 1420',
            'capacity_mbps = 1000.0',
            'underlay = "ipv4"',
        ]
        if pq_on and j - 1 < len(wg_pubs):
            lines.append(f'wg_public_key = "{wg_pubs[j - 1]}"')
        lines.append('')
    p = os.path.join(cfg_dir, f"n{i}.toml")
    with open(p, "w") as f:
        f.write("\n".join(lines))
    os.chmod(p, 0o600)
PY
  else
    echo "ERROR: unknown topology '${topo}'" >&2
    exit 1
  fi

  # -------------------------------------------------------------------------
  # Launch N veerd daemons under prlimit --nofile=256 (stagger N >= 50 to avoid
  # artificial synchronized t=0 thundering herd on single-host bridge).
  # -------------------------------------------------------------------------
    local v07_count=$((n - v06_n))
    for i in $(seq 1 "$n"); do
      local bin_i="$VEERD_BIN"
      if [[ "$topo" == "mx-epoch" && "$i" -gt "$v06_count" ]]; then
        bin_i="$VEERD_V05_BIN"
      elif (( v06_n > 0 && i > v07_count )); then
        bin_i="$VEERD_V06_BIN"
      fi
      prlimit --nofile=256 "$bin_i" --config "${cfg_dir}/n${i}.toml" >"${cfg_dir}/n${i}.log" 2>&1 &
      PIDS+=("$!")
      if (( n >= 50 )); then
        sleep 0.05
      fi
    done

  local ready=0
  for _ in $(seq 1 60); do
    ready=1
    for i in $(seq 1 "$n"); do
      if ! curl -sf --max-time 1 "http://127.0.0.1:$((19300 + i))/metrics" >/dev/null 2>&1; then
        ready=0
        break
      fi
    done
    [[ "$ready" -eq 1 ]] && break
    sleep 0.5
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "FAIL: not all ${n} veerd nodes became HTTP-ready in cell ${cid}" >&2
    for i in $(seq 1 "$n"); do
      if ! curl -sf --max-time 1 "http://127.0.0.1:$((19300 + i))/metrics" >/dev/null 2>&1; then
        echo "--- failed node n${i}.log ---" >&2
        tail -n 20 "${cfg_dir}/n${i}.log" >&2 || true
        break
      fi
    done
    exit 1
  fi

  sleep "$warm_s"

  # -------------------------------------------------------------------------
  # Phase-locked snapshot helper: waits for each node's `te_heartbeat_unix_ms`
  # edge (new `sec_tick` publish) in parallel and immediately reads netdev
  # counters within < 5 ms so G2 never suffers up to 1.0 s sec_tick phase skew.
  # At t1, steady-state cells wait for the edge that closes a whole number of LSA
  # refresh periods since that node's t0 edge (bench/scale/window.py).
  # -------------------------------------------------------------------------
  snapshot_phase() {
    local phase="$1"
    python3 - "$phase" "$n" "$topo" "$cdir" "${REPO_ROOT}/bench/scale" "$cell_json" <<'PY'
import concurrent.futures, json, subprocess, sys, time, urllib.request

phase, n, topo, cdir = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[5])
from window import read_hb, refresh_period_ticks, target_ticks, wait_closing_edge

cell = json.loads(sys.argv[6])
align = phase == "t1" and topo not in ("cut", "mx-epoch")
period = refresh_period_ticks(cell)
target = target_ticks(cell["measure_s"], period)

def read_netdev(i: int):
    ns = f"srv6-lab-sc-n{i}"
    raw = subprocess.check_output(["ip", "-n", ns, "-s", "-j", "link", "show"], text=True)
    devs = json.loads(raw)
    if topo in ("hub", "cut", "mx-epoch"):
        d = next(x for x in devs if x["ifname"] == "lab0")
        s = d["stats64"]
        return (s["tx"]["bytes"], s["tx"]["packets"], s["rx"]["bytes"], s["rx"]["packets"], 0, 0)
    elif topo == "per-pair":
        tb = tp = rb = rp = 0
        for d in devs:
            if d["ifname"].startswith("pt"):
                s = d["stats64"]
                tb += s["tx"]["bytes"]; tp += s["tx"]["packets"]
                rb += s["rx"]["bytes"]; rp += s["rx"]["packets"]
        return (tb, tp, rb, rp, 0, 0)
    else:
        tb = tp = rb = rp = ob = op = 0
        for d in devs:
            if d["ifname"].startswith("wgn"):
                s = d["stats64"]
                tb += s["tx"]["bytes"]; tp += s["tx"]["packets"]
                rb += s["rx"]["bytes"]; rp += s["rx"]["packets"]
            elif d["ifname"] == "u0":
                s = d["stats64"]
                ob = s["tx"]["bytes"]; op = s["tx"]["packets"]
        return (tb, tp, rb, rp, ob, op)

def snap_node(i: int):
    url_m = f"http://127.0.0.1:{19300 + i}/metrics"
    url_g = f"http://127.0.0.1:{19300 + i}/v1/graph"
    def fetch():
        return urllib.request.urlopen(url_m, timeout=10).read().decode("utf-8")
    if align:
        with open(f"{cdir}/raw/t0_n{i}.prom", encoding="utf-8") as f:
            t0_hb = read_hb(f.read())
        prom, aligned = wait_closing_edge(fetch, read_hb, t0_hb, target, period)
        if not aligned:
            print(f"WARN node {i}: no heartbeat edge closed a {target}-tick window", file=sys.stderr)
    else:
        prom = fetch()
        hb0 = read_hb(prom)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            time.sleep(0.005)
            cand = fetch()
            if read_hb(cand) > hb0:
                prom = cand
                break
    stats = read_netdev(i)
    graph = urllib.request.urlopen(url_g, timeout=10).read()
    with open(f"{cdir}/raw/{phase}_n{i}.prom", "w", encoding="utf-8") as f:
        f.write(prom)
    with open(f"{cdir}/raw/{phase}_n{i}.graph.json", "wb") as f:
        f.write(graph)
    return (i, stats)

# Aligned waits are mostly sleep; a shared pool would make queued nodes miss their edge.
with concurrent.futures.ThreadPoolExecutor(max_workers=n if align else min(n, 16)) as ex:
    rows = sorted(ex.map(snap_node, range(1, n + 1)), key=lambda x: x[0])

with open(f"{cdir}/netdev.csv", "a", encoding="utf-8") as f:
    for i, (tb, tp, rb, rp, ob, op) in rows:
        f.write(f"{phase},{i},{tb},{tp},{rb},{rp},{ob},{op}\n")
PY
  }

  # -------------------------------------------------------------------------
  # Snapshot t0
  # -------------------------------------------------------------------------
  echo "phase,node,tx_bytes,tx_packets,rx_bytes,rx_packets,outer_tx_bytes,outer_tx_packets" > "${cdir}/netdev.csv"
  echo "elapsed_s,node,vmrss_kib,vmhwm_kib,open_fds,sec_tick_total_us,sec_tick_max60_us" > "${cdir}/rss.csv"
  snapshot_phase t0
  local t0_ms
  t0_ms="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"

  # -------------------------------------------------------------------------
  # Measurement window (regular sampling OR asymmetric cut test for C-* cells)
  # -------------------------------------------------------------------------
  if [[ "$topo" == "cut" ]]; then
    sleep 3
    local cut_start_ms
    cut_start_ms="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
    ip netns exec srv6-lab-sc-n2 nft add table ip veercut
    ip netns exec srv6-lab-sc-n2 nft 'add chain ip veercut in { type filter hook input priority 0; policy accept; }'
    ip netns exec srv6-lab-sc-n2 nft add rule ip veercut in ip saddr 10.1.2.1 drop

    python3 - "$cut_s" "$cut_start_ms" "${cdir}/cut_trace.json" <<'PY'
import json, sys, time, urllib.request
cut_s = int(sys.argv[1])
cut_start_ms = int(sys.argv[2])
out_path = sys.argv[3]
deadline = time.monotonic() + cut_s
y_lost_o_lsa = False
y_polls = 0
obs_detect_ms = None
while time.monotonic() < deadline:
    now_ms = int(time.monotonic() * 1000)
    try:
        g2 = json.loads(urllib.request.urlopen("http://127.0.0.1:19302/v1/graph", timeout=0.5).read())
        has_o_lsa = any(e.get("dst") == 1 and e.get("src", 0) >= 3 for e in g2.get("edges", []))
        y_polls += 1
        if not has_o_lsa:
            y_lost_o_lsa = True
    except Exception:
        pass
    if obs_detect_ms is None:
        try:
            g3 = json.loads(urllib.request.urlopen("http://127.0.0.1:19303/v1/graph", timeout=0.5).read())
            edge_12_up = any(
                e.get("src") == 1 and e.get("dst") == 2 and not e.get("link_down", False)
                for e in g3.get("edges", [])
            )
            if not edge_12_up:
                obs_detect_ms = now_ms - cut_start_ms
        except Exception:
            pass
    time.sleep(0.1)
open(out_path, "w").write(json.dumps({
    "cut_duration_s": cut_s,
    "y_polls": y_polls,
    "y_lost_o_lsa": y_lost_o_lsa,
    "observer_detect_ms": obs_detect_ms,
}, indent=2) + "\n")
PY
    ip netns exec srv6-lab-sc-n2 nft delete table ip veercut 2>/dev/null || true
    sleep 5
  elif [[ "$topo" == "mx-epoch" ]]; then
    # Phase 1 already waited warm_s > 3 * lsa_ttl_s and snapped t0; verify mixed v2 stability,
    # then stop v0.5 nodes for Phase 2 (upgrade to veer/v3), then restart v0.5 nodes for Phase 3 (revert to v2).
    local p1_json
    p1_json="$(python3 - "$n" "$v06_count" <<'PY'
import json, re, sys, urllib.request
n, v06 = int(sys.argv[1]), int(sys.argv[2])
all_v2 = True
min_edges = 10**9
for i in range(1, n + 1):
    g = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/v1/graph", timeout=2).read())
    min_edges = min(min_edges, len(g.get("edges", [])))
    if i <= v06:
        m = urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/metrics", timeout=2).read().decode()
        v2 = re.search(r'^te_wire_epoch\{epoch="v2"\}\s+(\S+)', m, re.M)
        v3 = re.search(r'^te_wire_epoch\{epoch="v3"\}\s+(\S+)', m, re.M)
        if not (v2 and v2.group(1) == "1" and v3 and v3.group(1) == "0"):
            all_v2 = False
print(json.dumps({"phase1_all_v2": all_v2, "phase1_min_edges": min_edges, "phase1_graph_complete": min_edges >= n * (n - 1)}))
PY
)"
    echo "  [MX] Phase 1: ${p1_json}"

    for i in $(seq $((v06_count + 1)) "$n"); do
      local pid="${PIDS[$((i - 1))]}"
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      PIDS[$((i - 1))]=""
    done

    local p2_json
    p2_json="$(python3 - "$v06_count" "$lsa_ttl" <<'PY'
import json, re, sys, time, urllib.request
v06, lsa_ttl = int(sys.argv[1]), int(sys.argv[2])
t0 = time.monotonic()
deadline = t0 + lsa_ttl * 4 + 18
all_v3 = False
upgrade_s = None
while time.monotonic() < deadline:
    ok_all = True
    for i in range(1, v06 + 1):
        m = urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/metrics", timeout=2).read().decode()
        v3 = re.search(r'^te_wire_epoch\{epoch="v3"\}\s+(\S+)', m, re.M)
        if not (v3 and v3.group(1) == "1"):
            ok_all = False
            break
    if ok_all:
        all_v3 = True
        upgrade_s = round(time.monotonic() - t0, 2)
        break
    time.sleep(0.5)
time.sleep(5.0)
verify_ok = 0
bad_sig = 0
min_edges = 10**9
for i in range(1, v06 + 1):
    m = urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/metrics", timeout=2).read().decode()
    okm = re.search(r'^te_identity_verify_total\{result="ok"\}\s+(\d+)', m, re.M)
    bsm = re.search(r'^te_identity_verify_total\{result="bad_sig"\}\s+(\d+)', m, re.M)
    if okm: verify_ok += int(okm.group(1))
    if bsm: bad_sig += int(bsm.group(1))
    g = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/v1/graph", timeout=2).read())
    min_edges = min(min_edges, len(g.get("edges", [])))
print(json.dumps({
    "phase2_all_v3": all_v3,
    "phase2_upgrade_s": upgrade_s,
    "phase2_verify_ok": verify_ok,
    "phase2_bad_sig": bad_sig,
    "phase2_min_edges": min_edges,
    "phase2_graph_complete": min_edges >= v06 * (v06 - 1),
}))
PY
)"
    echo "  [MX] Phase 2: ${p2_json}"

    local rejoin_start_ms
    rejoin_start_ms="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
    for i in $(seq $((v06_count + 1)) "$n"); do
      prlimit --nofile=256 "$VEERD_V05_BIN" --config "${cfg_dir}/n${i}.toml" >>"${cfg_dir}/n${i}.log" 2>&1 &
      PIDS[$((i - 1))]="$!"
    done

    local used_real_v05="true"
    local v05_ver
    v05_ver="$("$VEERD_V05_BIN" --version)"

    python3 - "$n" "$v06_count" "$rejoin_start_ms" "$p1_json" "$p2_json" "$used_real_v05" "$v05_ver" "${cdir}/mx_trace.json" <<'PY'
import json, re, sys, time, urllib.request
n, v06, start_ms = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
p1 = json.loads(sys.argv[4])
p2 = json.loads(sys.argv[5])
used_real = sys.argv[6] == "true"
v05_ver = sys.argv[7]
out_path = sys.argv[8]
deadline = time.monotonic() + 18.0
reverted = False
revert_ms = None
while time.monotonic() < deadline:
    ok_all = True
    for i in range(1, v06 + 1):
        m = urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/metrics", timeout=1).read().decode()
        v2 = re.search(r'^te_wire_epoch\{epoch="v2"\}\s+(\S+)', m, re.M)
        v3 = re.search(r'^te_wire_epoch\{epoch="v3"\}\s+(\S+)', m, re.M)
        if not (v2 and v2.group(1) == "1" and v3 and v3.group(1) == "0"):
            ok_all = False
            break
    if ok_all:
        reverted = True
        revert_ms = int(time.monotonic() * 1000) - start_ms
        break
    time.sleep(0.1)
conv_deadline = time.monotonic() + 12.0
min_edges = 0
while time.monotonic() < conv_deadline:
    min_edges = 10**9
    ok_g = True
    for i in range(1, n + 1):
        try:
            g = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{19300 + i}/v1/graph", timeout=1).read())
            min_edges = min(min_edges, len(g.get("edges", [])))
        except Exception:
            ok_g = False
            min_edges = 0
            break
    if ok_g and min_edges >= n * (n - 1):
        break
    time.sleep(0.25)
trace = {}
trace.update(p1)
trace.update(p2)
trace.update({
    "phase3_reverted_v2": reverted,
    "phase3_revert_ms": revert_ms,
    "phase3_min_edges": min_edges,
    "phase3_graph_complete": min_edges >= n * (n - 1),
    "used_real_v05_binary": used_real,
    "v05_version": v05_ver,
})
open(out_path, "w").write(json.dumps(trace, indent=2) + "\n")
print("  [MX] Phase 3:", json.dumps(trace))
PY
  else
    # Stop sampling shortly before the t1 target edge; snapshot_phase waits for the edge itself.
    local elapsed=0 sample_until_ms start_ms left_ms
    sample_until_ms="$(python3 -B "${REPO_ROOT}/bench/scale/window.py" sample-until "$cell_json" "${cdir}/raw")"
    start_ms="$(date +%s%3N)"
    left_ms=$((sample_until_ms - start_ms))
    while (( left_ms > 0 )); do
      (( left_ms > 5000 )) && left_ms=5000
      (( left_ms > 0 )) && sleep "$((left_ms / 1000)).$(printf '%03d' $((left_ms % 1000)))"
      elapsed=$((($(date +%s%3N) - start_ms) / 1000))
      for i in $(seq 1 "$n"); do
        local pid="${PIDS[$((i - 1))]}"
        local rss_kib hwm_kib fds tick_tot tick_max
        rss_kib="$(awk '/^VmRSS:/{print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
        hwm_kib="$(awk '/^VmHWM:/{print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
        fds="$(ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l || echo 0)"
        if (( i <= 4 || i == n )); then
          local m
          m="$(curl -sf --max-time 1 "http://127.0.0.1:$((19300 + i))/metrics" 2>/dev/null || true)"
          tick_tot="$(awk '/^te_sec_tick_duration_us\{phase="total"\}/{print $2}' <<<"$m")"
          tick_max="$(awk '/^te_sec_tick_max_60s_us /{print $2}' <<<"$m")"
        else
          tick_tot=""
          tick_max=""
        fi
        echo "${elapsed},${i},${rss_kib:-0},${hwm_kib:-0},${fds:-0},${tick_tot:-0},${tick_max:-0}" >> "${cdir}/rss.csv"
      done
      left_ms=$((sample_until_ms - $(date +%s%3N)))
    done
  fi

  # -------------------------------------------------------------------------
  # Snapshot t1 + Gate G11 (zero proto 199 writes in Observe mode)
  # -------------------------------------------------------------------------
  snapshot_phase t1
  local t1_ms
  t1_ms="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
  local proto199_writes=0
  for i in $(seq 1 "$n"); do
    local ns="srv6-lab-sc-n${i}"
    local pid="${PIDS[$((i - 1))]}"
    local rss_kib hwm_kib fds
    rss_kib="$(awk '/^VmRSS:/{print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
    hwm_kib="$(awk '/^VmHWM:/{print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
    fds="$(ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l || echo 0)"
    echo "final,${i},${rss_kib:-0},${hwm_kib:-0},${fds:-0},0,0" >> "${cdir}/rss.csv"

    local r4 r6 nh
    r4="$(ip -n "$ns" -4 route show table all proto 199 2>/dev/null | wc -l || echo 0)"
    r6="$(ip -n "$ns" -6 route show table all proto 199 2>/dev/null | wc -l || echo 0)"
    nh="$(ip -n "$ns" nexthop show proto 199 2>/dev/null | wc -l || echo 0)"
    proto199_writes=$((proto199_writes + r4 + r6 + nh))
  done

  python3 - "$t0_ms" "$t1_ms" "$proto199_writes" "${cdir}/timing.json" <<'PY'
import json, sys
t0, t1, p199, out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
open(out, "w").write(json.dumps({
    "duration_s": (t1 - t0) / 1000.0,
    "proto199_writes": p199,
}, indent=2) + "\n")
PY

  cleanup_cell
}

mapfile -t CELL_LINES < <(python3 - "${WORK_TMP}/cells.json" <<'PY'
import json, sys
for c in json.load(open(sys.argv[1])):
    print(json.dumps(c))
PY
)
for cell_json in "${CELL_LINES[@]}"; do
  run_cell "$cell_json"
done

# Gate G10: Verify host root-netns is byte-for-byte unchanged!
snapshot_root_netns "${WORK_TMP}/root-after.txt"
if ! diff -u "${WORK_TMP}/root-before.txt" "${WORK_TMP}/root-after.txt" > "${OUT_DIR}/root-netns.diff"; then
  echo "FAIL (G10): host root netns changed during scale benchmark!" >&2
  cat "${OUT_DIR}/root-netns.diff" >&2
  exit 1
fi
rm -f "${OUT_DIR}/root-netns.diff"
echo "PASS (G10): host root netns byte-for-byte unchanged"
python3 "${REPO_ROOT}/bench/manifest.py" verify --manifest "${OUT_DIR}/manifest.json" "${PROVENANCE_BINARIES[@]}"

# Run analyzer & gates G1-G11.
if [[ "$RUN_ASSERT" -eq 1 ]]; then
  python3 "${REPO_ROOT}/bench/scale/analyze.py" --dir "$OUT_DIR" --veerctl "$VEERCTL_BIN" --assert
else
  python3 "${REPO_ROOT}/bench/scale/analyze.py" --dir "$OUT_DIR" --veerctl "$VEERCTL_BIN"
fi
