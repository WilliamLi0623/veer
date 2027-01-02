#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# veer 60-second single-machine demo:
#   Creates 3 isolated network namespaces (A, B, relay C), connects them with veth + tc netem,
#   starts 3 veerd instances, injects +80 ms delay ONLY on B -> A, and shows:
#     - underlay ping only sees RTT jump (~40 ms -> ~120 ms)
#     - veer isolates the slow direction (B -> A) and steers ONLY B -> A via relay C (~30 ms)
#       while keeping A -> B on the direct path (~20 ms), recovering VRF SRv6 RTT to ~50 ms.
#   Ends with traffic over the installed routes: every ping answered, and (with nft) the packets seen
#   on the links of those paths only. REQUIRE_NFT=1 fails instead of skipping the link check.
#
# Usage: sudo ./demo/run.sh
set -euo pipefail

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run as root: sudo ./demo/run.sh" >&2
  exit 1
fi

for tool in ip tc curl python3 openssl ping sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: missing required command '$tool'" >&2
    exit 1
  fi
done

# Check Linux kernel >= 6.12
kver="$(uname -r | cut -d- -f1)"
if ! python3 - "$kver" <<'PY'
import sys
parts = sys.argv[1].split(".")
maj, min_ = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
sys.exit(0 if (maj > 6 or (maj == 6 and min_ >= 12)) else 1)
PY
then
  echo "ERROR: Linux kernel >= 6.12 required (found $(uname -r))." >&2
  echo "  Debian 13, Fedora 41+, and Arch work out of the box." >&2
  echo "  Ubuntu 24.04 ships 6.8 by default; install linux-generic-hwe-24.04." >&2
  echo "  On macOS/Windows, use demo/lima.yaml." >&2
  exit 1
fi

if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel must be 0 to run safely." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

find_agent() {
  for cand in \
    "${VEERD_BIN:-}" \
    "${TE_AGENT_BIN:-}" \
    "${REPO_ROOT}/target/release/veerd" \
    "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/veerd" \
    "${REPO_ROOT}/target/aarch64-unknown-linux-musl/release/veerd" \
    "$(command -v veerd 2>/dev/null || true)" \
    "/usr/local/bin/veerd" \
    "/usr/bin/veerd" \
    "${REPO_ROOT}/target/release/te-agent" \
    "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/te-agent" \
    "${REPO_ROOT}/target/aarch64-unknown-linux-musl/release/te-agent" \
    "$(command -v te-agent 2>/dev/null || true)" \
    "/usr/local/bin/te-agent" \
    "/usr/bin/te-agent"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

if ! AGENT_BIN="$(find_agent)"; then
  echo "ERROR: veerd binary not found." >&2
  echo "  Build it:  cargo build --release -p veerd" >&2
  echo "  Or set:    VEERD_BIN=/path/to/veerd sudo -E ./demo/run.sh" >&2
  exit 1
fi

# Verify seg6 / next-csid support directly via the kernel below (ip sr help exits non-zero in iproute2)
if ! command -v ip >/dev/null 2>&1; then
  echo "ERROR: iproute2 (ip) not found." >&2
  exit 1
fi

NS_A="srv6-lab-demo-a"
NS_B="srv6-lab-demo-b"
NS_C="srv6-lab-demo-c"
WORK_DIR="$(mktemp -d /tmp/veer-demo.XXXXXX)"
chmod 700 "$WORK_DIR"
PIDS=()

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  for ns in "$NS_A" "$NS_B" "$NS_C"; do
    if [[ -e "/run/netns/${ns}" ]]; then
      ip netns del "$ns" 2>/dev/null || true
    fi
  done
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

echo "=== veer 60-second single-machine demo ==="
echo "Using binary: $AGENT_BIN"
echo "Topology:     A <-> B direct (20 ms each way)"
echo "              A <-> C <-> B relay (15 ms + 15 ms = 30 ms each way)"
echo ""

# Ensure vrf kernel module is loaded before setting net.vrf.strict_mode
modprobe vrf 2>/dev/null || true

# ---------------------------------------------------------------------------
# Create 3 isolated network namespaces + veth links + tc netem delays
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

# Verify seg6local next-csid works on this kernel
if ! ip -n "$NS_A" -6 route replace fd7e:7e00:1::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0 2>/dev/null; then
  echo "ERROR: kernel lacks CONFIG_IPV6_SEG6_LWTUNNEL / next-csid support." >&2
  exit 1
fi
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

# Protect SRv6 SID block lookups in main table and attach overlay endpoints to vrf-c10
for ns in "$NS_A" "$NS_B" "$NS_C"; do
  ip -n "$ns" -6 rule add pref 100 to fd7e:7e00::/32 lookup main
done
ip -n "$NS_A" link add svc10 type dummy
ip -n "$NS_A" link set svc10 master vrf-c10 up
ip -n "$NS_A" addr add 10.99.1.1/24 dev svc10
ip -n "$NS_B" link add svc10 type dummy
ip -n "$NS_B" link set svc10 master vrf-c10 up
ip -n "$NS_B" addr add 10.99.2.1/24 dev svc10

# Point-to-point veth pairs (underlay IPv4 for probes/LSAs + IPv6 for SRv6 locators)
# A <-> B: 10.98.12.{1,2}/30, fd7e:98:12::{1,2}/64, delay 20 ms each way
ip -n "$NS_A" link add v-ab type veth peer name v-ba netns "$NS_B"
ip -n "$NS_A" addr add 10.98.12.1/30 dev v-ab
ip -n "$NS_B" addr add 10.98.12.2/30 dev v-ba
ip -n "$NS_A" -6 addr add fd7e:98:12::1/64 nodad dev v-ab
ip -n "$NS_B" -6 addr add fd7e:98:12::2/64 nodad dev v-ba
ip -n "$NS_A" link set v-ab up
ip -n "$NS_B" link set v-ba up
tc -n "$NS_A" qdisc add dev v-ab root netem delay 20ms
tc -n "$NS_B" qdisc add dev v-ba root netem delay 20ms

# A <-> C: 10.98.13.{1,2}/30, fd7e:98:13::{1,2}/64, delay 15 ms each way
ip -n "$NS_A" link add v-ac type veth peer name v-ca netns "$NS_C"
ip -n "$NS_A" addr add 10.98.13.1/30 dev v-ac
ip -n "$NS_C" addr add 10.98.13.2/30 dev v-ca
ip -n "$NS_A" -6 addr add fd7e:98:13::1/64 nodad dev v-ac
ip -n "$NS_C" -6 addr add fd7e:98:13::2/64 nodad dev v-ca
ip -n "$NS_A" link set v-ac up
ip -n "$NS_C" link set v-ca up
tc -n "$NS_A" qdisc add dev v-ac root netem delay 15ms
tc -n "$NS_C" qdisc add dev v-ca root netem delay 15ms

# C <-> B: 10.98.23.{1,2}/30, fd7e:98:23::{1,2}/64, delay 15 ms each way
ip -n "$NS_C" link add v-cb type veth peer name v-bc netns "$NS_B"
ip -n "$NS_C" addr add 10.98.23.1/30 dev v-cb
ip -n "$NS_B" addr add 10.98.23.2/30 dev v-bc
ip -n "$NS_C" -6 addr add fd7e:98:23::1/64 nodad dev v-cb
ip -n "$NS_B" -6 addr add fd7e:98:23::2/64 nodad dev v-bc
ip -n "$NS_C" link set v-cb up
ip -n "$NS_B" link set v-bc up
tc -n "$NS_C" qdisc add dev v-cb root netem delay 15ms
tc -n "$NS_B" qdisc add dev v-bc root netem delay 15ms

# Enable seg6 on veth links explicitly and install via-gateway /48 locator routes
# (Ethernet veths require explicit IPv6 nexthop gateways for NDP resolution).
ip netns exec "$NS_A" sysctl -q -w net.ipv6.conf.v-ab.seg6_enabled=1 net.ipv6.conf.v-ac.seg6_enabled=1
ip netns exec "$NS_B" sysctl -q -w net.ipv6.conf.v-ba.seg6_enabled=1 net.ipv6.conf.v-bc.seg6_enabled=1
ip netns exec "$NS_C" sysctl -q -w net.ipv6.conf.v-ca.seg6_enabled=1 net.ipv6.conf.v-cb.seg6_enabled=1

ip -n "$NS_A" -6 route replace fd7e:7e00:2::/48 via fd7e:98:12::2 dev v-ab
ip -n "$NS_A" -6 route replace fd7e:7e00:3::/48 via fd7e:98:13::2 dev v-ac
ip -n "$NS_B" -6 route replace fd7e:7e00:1::/48 via fd7e:98:12::1 dev v-ba
ip -n "$NS_B" -6 route replace fd7e:7e00:3::/48 via fd7e:98:23::1 dev v-bc
ip -n "$NS_C" -6 route replace fd7e:7e00:1::/48 via fd7e:98:13::1 dev v-ca
ip -n "$NS_C" -6 route replace fd7e:7e00:2::/48 via fd7e:98:23::2 dev v-cb

# ---------------------------------------------------------------------------
# Generate configs & launch 3 veerd instances
# ---------------------------------------------------------------------------
PSK="$(openssl rand -hex 32)"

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
min_hold_s = 5
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 1
node_name = "node-a"
netns = "${NS_A}"
probe_port = 52010
metrics_bind = "127.0.0.1:19281"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "v-ab"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "relay-c"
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
min_hold_s = 5
max_hold_s = 30
decay_s = 30
manage_fwmark_rules = false
manage_locator_routes = false

[probe]
node_id = 2
node_name = "node-b"
netns = "${NS_B}"
probe_port = 52010
metrics_bind = "127.0.0.1:19282"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "node-a"
iface = "v-ba"
local_addr = "10.98.12.2"
remote_addr = "10.98.12.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "relay-c"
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
node_name = "relay-c"
netns = "${NS_C}"
probe_port = 52010
metrics_bind = "127.0.0.1:19283"
psk_hex = "${PSK}"
probe_interval_ms = 50
lsa_interval_s = 1
lsa_ttl_s = 10

[[probe.adjacencies]]
peer_id = 1
peer_name = "node-a"
iface = "v-ca"
local_addr = "10.98.13.2"
remote_addr = "10.98.13.1"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "v-cb"
local_addr = "10.98.23.1"
remote_addr = "10.98.23.2"
remote_port = 52010
configured_mtu = 1500
capacity_mbps = 1000.0
EOF

for n in a b c; do
  "$AGENT_BIN" --config "${WORK_DIR}/${n}.toml" >"${WORK_DIR}/${n}.log" 2>&1 &
  PIDS+=($!)
done

wait_api() {
  local port="$1"
  for _ in $(seq 1 40); do
    curl -fsS --max-time 1 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1 && return 0
    sleep 0.25
  done
  return 1
}

wait_api 19281 && wait_api 19282 && wait_api 19283 || {
  echo "ERROR: one or more demo agents failed to start:" >&2
  for n in a b c; do echo "--- ${n}.log ---" >&2; cat "${WORK_DIR}/${n}.log" >&2 || true; done
  exit 1
}

# Counts the SRv6 packets of the traffic check (they are the only large ones) on one incoming link.
count_in() { # <netns> <dev>
  ip netns exec "$1" nft list chain ip6 veerdemo in \
    | awk -v d="\"$2\"" '$1 == "iifname" && $2 == d {for (i = 1; i < NF; i++) if ($i == "packets") {print $(i + 1); found = 1}} END {exit !found}'
}

# 20 pings from A over the installed routes: requests must cross A -> B directly, replies B -> C -> A.
check_traffic() {
  local out got ns hops=0 ping_a=(ip netns exec "$NS_A" ping -I vrf-c10)
  if ip netns exec "$NS_A" ip vrf exec vrf-c10 true 2>/dev/null; then
    ping_a=(ip netns exec "$NS_A" ip vrf exec vrf-c10 ping -I 10.99.1.1)
  fi
  if command -v nft >/dev/null 2>&1 && ip netns exec "$NS_A" nft list tables >/dev/null 2>&1; then
    hops=1
    for ns in "$NS_A" "$NS_B" "$NS_C"; do
      ip netns exec "$ns" nft -f - <<'EOF'
table ip6 veerdemo {
  chain in {
    type filter hook prerouting priority -300; policy accept;
  }
}
EOF
    done
    for link in "$NS_A v-ab" "$NS_A v-ac" "$NS_B v-ba" "$NS_B v-bc" "$NS_C v-ca" "$NS_C v-cb"; do
      ip netns exec "${link% *}" nft add rule ip6 veerdemo in iifname "${link#* }" \
        ip6 daddr fd7e:7e00::/32 meta length gt 1000 counter
    done
  fi
  "${ping_a[@]}" -c 1 -W 1 10.99.2.1 >/dev/null 2>&1 || true # warm up neighbor discovery
  out="$("${ping_a[@]}" -q -c 20 -i 0.05 -s 1200 -W 2 10.99.2.1 2>&1 || true)"
  got="$(awk '/packets transmitted/{print $4}' <<< "$out")"
  if [[ "${got:-0}" != "20" ]]; then
    echo "RESULT: FAIL: ${got:-0} of 20 pings from A to B were answered over the installed paths." >&2
    echo "$out" >&2
    return 1
  fi
  if ((hops == 0)); then
    if [[ "${REQUIRE_NFT:-0}" == "1" ]]; then
      echo "RESULT: FAIL: nft is missing or the kernel has no nf_tables, and REQUIRE_NFT=1." >&2
      return 1
    fi
    echo "Traffic check: 20/20 pings answered. SKIP: no usable nft, the links they crossed were not counted."
    return 0
  fi
  # Requests: A -> B on v-ba. Replies: B -> C on v-cb, C -> A on v-ac. Nothing on the other three.
  local ab cb ca s1 s2 s3
  if ! { ab="$(count_in "$NS_B" v-ba)" && cb="$(count_in "$NS_C" v-cb)" && ca="$(count_in "$NS_A" v-ac)" \
    && s1="$(count_in "$NS_A" v-ab)" && s2="$(count_in "$NS_B" v-bc)" && s3="$(count_in "$NS_C" v-ca)"; }; then
    echo "RESULT: FAIL: a link counter could not be read." >&2
    return 1
  fi
  if ((ab < 20 || cb < 20 || ca < 20 || s1 + s2 + s3 != 0)); then
    echo "RESULT: FAIL: traffic did not take the expected hops: A->B direct=${ab}, B->C=${cb}, C->A=${ca}, other links=$((s1 + s2 + s3))." >&2
    return 1
  fi
  echo "Traffic check: 20/20 pings answered; requests A -> B (${ab}), replies B -> C (${cb}) -> A (${ca})."
}

show_snapshot() {
  local label="$1"
  local underlay_rtt vrf_rtt
  underlay_rtt="$(ip netns exec "$NS_A" ping -q -c 3 -i 0.1 -W 1 10.98.12.2 2>/dev/null | awk -F'/' '/rtt/{print $5 " ms"}' || echo "n/a")"
  # Warm ARP/NDP cache on the current SRv6 path so avg RTT reflects forwarding, not first-packet resolution.
  ip netns exec "$NS_A" ip vrf exec vrf-c10 ping -I 10.99.1.1 -c 1 -W 1 10.99.2.1 >/dev/null 2>&1 || true
  vrf_rtt="$(ip netns exec "$NS_A" ip vrf exec vrf-c10 ping -I 10.99.1.1 -q -c 3 -i 0.1 -W 1 10.99.2.1 2>/dev/null | awk -F'/' '/rtt/{print $5 " ms"}' || true)"
  if [[ -z "$vrf_rtt" ]]; then
    vrf_rtt="$(ip netns exec "$NS_A" ping -I vrf-c10 -q -c 3 -i 0.1 -W 1 10.99.2.1 2>/dev/null | awk -F'/' '/rtt/{print $5 " ms"}' || echo "n/a")"
  fi
  python3 - "$label" "$underlay_rtt" "$vrf_rtt" <<'PY'
import json, sys, urllib.request
label, underlay_rtt, vrf_rtt = sys.argv[1], sys.argv[2], sys.argv[3]
def get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2) as r:
        return json.loads(r.read().decode())
try:
    pa = get(19281, "/v1/paths")[0]
    pb = get(19282, "/v1/paths")[0]
    ga = get(19281, "/v1/graph")
    a_hops = pa.get("active_hops", [])
    b_hops = pb.get("active_hops", [])
    edges = {(e["src"], e["dst"]): e["delay_ms"] for e in ga.get("edges", [])}
except Exception as exc:
    print(f"--- {label} ---")
    print(f"  underlay ping A<->B RTT : {underlay_rtt}")
    print(f"  VRF SRv6 ping A<->B RTT : {vrf_rtt}")
    print(f"  veer status             : (converging: {exc})")
    raise SystemExit(0)
names = {1: "A", 2: "B", 3: "C"}
def fmt_hops(h):
    return " -> ".join(names.get(x, str(x)) for x in h) if h else "(converging)"
def path_est(h):
    if not h or len(h) < 2:
        return None
    total = 0.0
    for u, v in zip(h, h[1:]):
        if (u, v) not in edges:
            return None
        total += edges[(u, v)]
    return total
def fmt_ms(v):
    return f"{v:5.1f} ms" if v is not None else "  n/a   "
a_direct, a_sel = edges.get((1, 2)), path_est(a_hops)
b_direct, b_sel = edges.get((2, 1)), path_est(b_hops)
print(f"--- {label} ---")
print(f"  underlay ping A<->B RTT : {underlay_rtt}")
print(f"  VRF SRv6 ping A<->B RTT : {vrf_rtt}")
print(f"  veer A -> B             : direct_edge={fmt_ms(a_direct)}  selected_path={fmt_ms(a_sel)}  path=[{fmt_hops(a_hops)}]")
print(f"  veer B -> A             : direct_edge={fmt_ms(b_direct)}  selected_path={fmt_ms(b_sel)}  path=[{fmt_hops(b_hops)}]")
PY
}

echo "Waiting for initial convergence (~10 s)..."
for _ in $(seq 1 20); do
  if python3 - <<'PY'
import json, urllib.request
try:
    pa = json.loads(urllib.request.urlopen("http://127.0.0.1:19281/v1/paths", timeout=1).read())
    pb = json.loads(urllib.request.urlopen("http://127.0.0.1:19282/v1/paths", timeout=1).read())
    if pa and pb and pa[0]["active_hops"] == [1, 2] and pb[0]["active_hops"] == [2, 1]:
        raise SystemExit(0)
except Exception:
    pass
raise SystemExit(1)
PY
  then
    break
  fi
  sleep 1
done

show_snapshot "BASELINE (symmetric 20 ms each way)"
echo ""
echo ">>> Injecting +80 ms delay ONLY on B -> A (tc netem delay 100ms on v-ba)..."
tc -n "$NS_B" qdisc change dev v-ba root netem delay 100ms
show_snapshot "IMMEDIATELY AFTER +80 ms ON B -> A (before reroute)"
echo "Waiting for veer to detect shift and reroute B -> A..."

rerouted=0
for _ in $(seq 1 30); do
  if python3 - <<'PY'
import json, urllib.request
try:
    pb = json.loads(urllib.request.urlopen("http://127.0.0.1:19282/v1/paths", timeout=1).read())
    if pb and pb[0]["active_hops"] == [2, 3, 1]:
        raise SystemExit(0)
except Exception:
    pass
raise SystemExit(1)
PY
  then
    rerouted=1
    break
  fi
  sleep 1
done

echo ""
show_snapshot "AFTER VEER REROUTED B -> A VIA C"
echo ""
if [[ "$rerouted" == "1" ]]; then
  check_traffic || exit 1
  echo "RESULT: PASS: A -> B stayed direct [A -> B]; B -> A veered via relay [B -> C -> A]."
else
  echo "RESULT: TIMEOUT: B -> A did not switch within 30 s." >&2
  exit 1
fi
echo "Cleaning up srv6-lab-demo-* namespaces..."
