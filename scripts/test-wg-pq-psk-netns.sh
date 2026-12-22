#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Real-kernel T2 integration & fault-injection suite for native `veer-pqk/1` hybrid
# ML-KEM-768 + X25519 WireGuard PSK rotation and 0-byte PQ `veer/v3` pair-MAC (`v0.7.0` PR 6).
#
# Runs strictly inside ephemeral `srv6-lab-pq-*` network namespaces with ground-truth
# `veer-ab-probe` UDP loss measurement and root-netns zero-contamination snapshot checks.
#
# Scenarios (Plan Section 2.2):
#   (1) 10 steady rotations with 0 packet loss + 0-byte PQ pair-MAC + doctor #17 PASS
#   (2) Install skew 3 s (`VEER_FI_PQK=delay_install_ms=3000`) with 0 packet loss
#   (3) M4 drop (`VEER_FI_PQK=drop_once=M4` -> cached M4 replay) with 0 packet loss
#   (4) M3 drop (netfilter M3 drop -> anti-deadlock ladder rung `prev`) with 0 packet loss
#   (5) Single-side `veerd` restart (pair-MAC `k_classic` fallback -> PQ recovery, 0 loss)
#   (6) Interface re-creation reboot model (zero fallback, `degraded_zero` observed, recovery to `pq`)
#   (7) `--rollback` freeze (Invariant S7: kernel PSK byte-identical before and after)
#
# Never prints raw PSK or private key bytes. Never modifies host root netns.
set -Eeuo pipefail

on_err() {
  local rc=$? line=$1
  echo "ERROR: script failed at line ${line} (rc=${rc})" >&2
  for f in "${WORK_DIR:-/nonexistent}"/n*.log; do
    [[ -f "$f" ]] || continue
    echo "--- $f (tail) ---" >&2
    tail -n 25 "$f" >&2 || true
  done
}
trap 'on_err $LINENO' ERR

VEERD_BIN="${VEERD_BIN:-./target/ci-fast/veerd}"
VEERD_FI_BIN="${VEERD_FI_BIN:-./target-fi/ci-fast/veerd}"
VEERCTL_BIN="${VEERCTL_BIN:-./target/ci-fast/veerctl}"
AB_PROBE_BIN="${AB_PROBE_BIN:-./target/ci-fast/veer-ab-probe}"

for b in "$VEERD_BIN" "$VEERD_FI_BIN" "$VEERCTL_BIN" "$AB_PROBE_BIN"; do
  if [[ ! -x "$b" ]]; then
    echo "ERROR: required binary '$b' is missing or not executable." >&2
    exit 1
  fi
done
for tool in ip wg nft curl python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: missing required tool '$tool'" >&2; exit 1; }
done
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

umask 077
WORK_DIR="$(mktemp -d /tmp/veer-pqk-t2.XXXXXX)"
chmod 700 "$WORK_DIR"
NS1="srv6-lab-pq-n1"
NS2="srv6-lab-pq-n2"
PID1=""
PID2=""

stop_daemons() {
  set +e
  for pid in "${PID1:-}" "${PID2:-}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "${PID1:-}" "${PID2:-}"; do
    if [[ -n "$pid" ]]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
  PID1=""
  PID2=""
  set -e
}

cleanup() {
  set +e
  stop_daemons
  ip netns del "$NS1" 2>/dev/null || true
  ip netns del "$NS2" 2>/dev/null || true
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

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

# Read WGPEER_A_PRESHARED_KEY via NETLINK_GENERIC and return "ZERO" or "NONZERO:<sha256_16>".
# Never prints raw PSK bytes.
nl_psk_tag() {
  local ns="$1" ifname="$2"
  ip netns exec "$ns" python3 - "$ifname" <<'PY'
import hashlib, socket, struct, sys

ifname = sys.argv[1]
NETLINK_GENERIC = 16
GENL_ID_CTRL = 16
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
NLM_F_REQUEST = 1
NLM_F_DUMP = 0x300
NLMSG_ERROR = 2
NLMSG_DONE = 3
WG_CMD_GET_DEVICE = 0
WGDEVICE_A_IFNAME = 2
WGDEVICE_A_PEERS = 8
WGPEER_A_PRESHARED_KEY = 2

def align4(n): return (n + 3) & ~3
def nla(t, payload):
    ln = 4 + len(payload)
    return struct.pack("HH", ln, t) + payload + b"\x00" * (align4(ln) - ln)
def parse_nlas(data):
    out, off = [], 0
    while off + 4 <= len(data):
        ln, t = struct.unpack_from("HH", data, off)
        if ln < 4 or off + ln > len(data): break
        out.append((t & 0x3fff, data[off + 4 : off + ln]))
        off += align4(ln)
    return out

s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
s.settimeout(3.0)
s.bind((0, 0))
body = nla(CTRL_ATTR_FAMILY_NAME, b"wireguard\x00")
hdr = struct.pack("IHHIIBBH", 20 + len(body), GENL_ID_CTRL, NLM_F_REQUEST, 1, 0, CTRL_CMD_GETFAMILY, 1, 0)
s.send(hdr + body)
resp = s.recv(16384)
fam_id = None
for t, v in parse_nlas(resp[20:]):
    if t == CTRL_ATTR_FAMILY_ID and len(v) == 2:
        fam_id = struct.unpack("H", v)[0]
assert fam_id is not None

body = nla(WGDEVICE_A_IFNAME, ifname.encode() + b"\x00")
hdr = struct.pack("IHHIIBBH", 20 + len(body), fam_id, NLM_F_REQUEST | NLM_F_DUMP, 2, 0, WG_CMD_GET_DEVICE, 1, 0)
s.send(hdr + body)
psk = None
done = False
while not done:
    buf = s.recv(65536)
    off = 0
    while off + 16 <= len(buf):
        mlen, mtype, mflags, mseq, mpid = struct.unpack_from("IHHII", buf, off)
        if mlen < 16 or off + mlen > len(buf): break
        if mtype == NLMSG_DONE:
            done = True
            break
        if mtype == NLMSG_ERROR:
            raise RuntimeError("WG_CMD_GET_DEVICE error")
        if mtype == fam_id and mlen >= 20:
            for t, v in parse_nlas(buf[off + 20 : off + mlen]):
                if t == WGDEVICE_A_PEERS:
                    for _, pb in parse_nlas(v):
                        for pt, pv in parse_nlas(pb):
                            if pt == WGPEER_A_PRESHARED_KEY and len(pv) == 32:
                                psk = pv
        off += align4(mlen)
s.close()
assert psk is not None and len(psk) == 32
if psk == b"\x00" * 32:
    print("ZERO")
else:
    print("NONZERO:" + hashlib.sha256(psk).hexdigest()[:16])
PY
}

# Fetch a single Prometheus metric line value from http://127.0.0.1:<port>/metrics (exact prefix match).
# Uses Python urllib directly to avoid pipe SIGPIPE (rc=141) under set -o pipefail.
prom_val() {
  local port="$1" metric="$2"
  python3 - "$port" "$metric" <<'PY'
import sys, urllib.request
port, target = sys.argv[1], sys.argv[2]
try:
    body = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2.0).read().decode("utf-8", "replace")
except Exception:
    print(-1)
    sys.exit(0)
for line in body.splitlines():
    if line.startswith(target + " "):
        try:
            print(int(float(line.split()[-1])))
        except Exception:
            print(0)
        sys.exit(0)
print(-1)
PY
}

wait_metric_ge() {
  local port="$1" metric="$2" want="$3" timeout_s="$4"
  local deadline=$(( $(date +%s) + timeout_s ))
  local cur=-1
  while (( $(date +%s) <= deadline )); do
    cur="$(prom_val "$port" "$metric")"
    if [[ "$cur" =~ ^[0-9]+$ ]] && (( cur >= want )); then
      return 0
    fi
    sleep 0.25
  done
  echo "ERROR: timeout (${timeout_s}s) waiting for port=${port} ${metric} >= ${want} (last=${cur})" >&2
  for f in "${WORK_DIR}"/n*.log; do
    [[ -f "$f" ]] || continue
    echo "--- $f (tail) ---" >&2
    tail -n 30 "$f" >&2 || true
  done
  return 1
}

# Start veer-ab-probe across wg0 (n1 -> n2) in background; call finish_ab_probe to verify loss.
AB_RECV_PID=""
AB_SEND_PID=""
AB_TAG=""

start_ab_probe() {
  local tag="$1" dur_s="$2" pps="${3:-25}"
  AB_TAG="$tag"
  rm -f "${WORK_DIR}/ab_${tag}_recv.csv" "${WORK_DIR}/ab_${tag}_sent.csv"
  ip netns exec "$NS2" "$AB_PROBE_BIN" recv \
    --bind 10.219.1.2:19601 \
    --out "${WORK_DIR}/ab_${tag}_recv.csv" \
    --duration-s "$((dur_s + 2))" &
  AB_RECV_PID="$!"
  sleep 0.2
  ip netns exec "$NS1" "$AB_PROBE_BIN" send \
    --bind 10.219.1.1:0 \
    --target 10.219.1.2:19601 \
    --pps "$pps" \
    --duration-s "$dur_s" \
    --sent-out "${WORK_DIR}/ab_${tag}_sent.csv" \
    --dir-tag 1 &
  AB_SEND_PID="$!"
}

finish_ab_probe() {
  local require_zero_loss="$1"
  if [[ -n "$AB_SEND_PID" ]]; then
    wait "$AB_SEND_PID" || true
  fi
  if [[ -n "$AB_RECV_PID" ]]; then
    sleep 0.3
    kill -TERM "$AB_RECV_PID" 2>/dev/null || true
    wait "$AB_RECV_PID" 2>/dev/null || true
  fi
  AB_SEND_PID=""
  AB_RECV_PID=""
  python3 - "${WORK_DIR}/ab_${AB_TAG}_sent.csv" "${WORK_DIR}/ab_${AB_TAG}_recv.csv" "$require_zero_loss" "$AB_TAG" <<'PY'
import sys
sent_p, recv_p, req_zero, tag = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
sent = sum(1 for _ in open(sent_p)) - 1
recv = sum(1 for _ in open(recv_p)) - 1
loss = max(0, sent - recv)
print(f"  [ab-probe:{tag}] sent={sent} recv={recv} loss={loss}")
assert sent >= 20, f"{tag}: too few packets sent ({sent})"
if req_zero:
    assert loss == 0, f"{tag}: expected 0 loss, got {loss} (sent={sent}, recv={recv})"
else:
    assert recv > 0, f"{tag}: expected packets received, got 0"
PY
}

# Preload wireguard module BEFORE root snapshot so autoload cannot alter host state.
modprobe wireguard 2>/dev/null || true
ip netns del "$NS1" 2>/dev/null || true
ip netns del "$NS2" 2>/dev/null || true
snapshot_root_netns "${WORK_DIR}/root-before.txt"

echo "=== T2 PQ Suite (kernel $(uname -r)) ==="

# 1. Generate ephemeral WireGuard + Ed25519 mesh identity keys (strictly inside WORK_DIR).
wg genkey > "${WORK_DIR}/wg1.key"
wg pubkey < "${WORK_DIR}/wg1.key" > "${WORK_DIR}/wg1.pub"
wg genkey > "${WORK_DIR}/wg2.key"
wg pubkey < "${WORK_DIR}/wg2.key" > "${WORK_DIR}/wg2.pub"
chmod 600 "${WORK_DIR}/wg1.key" "${WORK_DIR}/wg2.key"
WG1_PUB="$(cat "${WORK_DIR}/wg1.pub")"
WG2_PUB="$(cat "${WORK_DIR}/wg2.pub")"

ADMIN_PK="$("$VEERCTL_BIN" mesh keygen --out "${WORK_DIR}/admin.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
N1_PK="$("$VEERCTL_BIN" mesh keygen --out "${WORK_DIR}/n1.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
N2_PK="$("$VEERCTL_BIN" mesh keygen --out "${WORK_DIR}/n2.key" | awk -F'"' '/^ed25519_pk/ {print $2}')"
cat > "${WORK_DIR}/registry.unsigned.toml" <<EOF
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
EOF
"$VEERCTL_BIN" mesh sign-registry \
  --admin-key "${WORK_DIR}/admin.key" \
  --in "${WORK_DIR}/registry.unsigned.toml" \
  --out "${WORK_DIR}/registry.toml" >/dev/null

PSK_HEX="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

# 2. Build isolated 2-node netns underlay + WireGuard pair.
ip netns add "$NS1"
ip netns add "$NS2"
for ns in "$NS1" "$NS2"; do
  ip -n "$ns" link set lo up
  ip -n "$ns" link add vrf-te type vrf table 100
  ip -n "$ns" link set vrf-te up
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
done
ip -n "$NS1" link add veth-u type veth peer name veth-u netns "$NS2"
ip -n "$NS1" addr add 198.51.100.1/30 dev veth-u
ip -n "$NS2" addr add 198.51.100.2/30 dev veth-u
ip -n "$NS1" link set veth-u up
ip -n "$NS2" link set veth-u up

create_wg_iface() {
  local ns="$1" keyf="$2" lport="$3" peer_pub="$4" peer_ep="$5" local_cidr="$6"
  local priv_key
  priv_key="$(cat "$keyf")"
  ip -n "$ns" link del wg0 2>/dev/null || true
  ip -n "$ns" link add wg0 type wireguard
  ip -n "$ns" addr add "$local_cidr" dev wg0
  # Pipe via /dev/stdin so `wg` never calls fopen() on /tmp (avoids Ubuntu AppArmor denial).
  printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 10.219.1.0/30\n' \
    "$priv_key" "$lport" "$peer_pub" "$peer_ep" \
    | ip netns exec "$ns" wg setconf wg0 /dev/stdin
  ip -n "$ns" link set wg0 up
}

wait_psk_equal() {
  local expect_not="${1:-}"
  local deadline=$(( $(date +%s) + 8 ))
  local p1="" p2=""
  while (( $(date +%s) <= deadline )); do
    p1="$(nl_psk_tag "$NS1" wg0)"
    p2="$(nl_psk_tag "$NS2" wg0)"
    if [[ "$p1" != "ZERO" && "$p1" == "$p2" ]]; then
      if [[ -z "$expect_not" || "$p1" != "$expect_not" ]]; then
        printf '%s\n' "$p1"
        return 0
      fi
    fi
    sleep 0.2
  done
  echo "ERROR: PSK did not converge to matching non-zero value (n1=${p1}, n2=${p2}, expect_not=${expect_not})" >&2
  return 1
}
wait_wg_ping() {
  local ns="$1" dst="$2"
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if ip netns exec "$ns" ping -c 1 -W 2 "$dst" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: wg ping from ${ns} to ${dst} failed after 10 attempts" >&2
  ip netns exec "$NS1" wg show wg0 >&2 || true
  ip netns exec "$NS2" wg show wg0 >&2 || true
  return 1
}

create_wg_iface "$NS1" "${WORK_DIR}/wg1.key" 51941 "$WG2_PUB" "198.51.100.2:51942" "10.219.1.1/30"
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"

write_node_cfg() {
  local idx="$1" peer_idx="$2" ns="$3" mport="$4" l_ip="$5" r_ip="$6" peer_wg_pub="$7"
  cat > "${WORK_DIR}/n${idx}.toml" <<EOF
manage_locator_routes = false
manage_fwmark_rules = false
wg_write_enabled = true
wg_pq_psk_enabled = true
wg_pq_port = 52040
[identity]
mode = "enforce"
wire_epoch = "auto"
mesh_admin_pk = "${ADMIN_PK}"
node_key_path = "${WORK_DIR}/n${idx}.key"
registry_path = "${WORK_DIR}/registry.toml"
registry_state_path = "${WORK_DIR}/n${idx}.reg.state"
[probe]
node_id = ${idx}
node_name = "pq-n${idx}"
netns = "${ns}"
metrics_bind = "127.0.0.1:${mport}"
probe_interval_ms = 500
psk_hex = "${PSK_HEX}"
[[probe.adjacencies]]
peer_id = ${peer_idx}
peer_name = "pq-n${peer_idx}"
iface = "wg0"
local_addr = "${l_ip}"
remote_addr = "${r_ip}"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "${peer_wg_pub}"
EOF
}

write_node_cfg 1 2 "$NS1" 19481 "10.219.1.1" "10.219.1.2" "$WG2_PUB"
write_node_cfg 2 1 "$NS2" 19482 "10.219.1.2" "10.219.1.1" "$WG1_PUB"
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --check-config >/dev/null
"$VEERD_BIN" --config "${WORK_DIR}/n2.toml" --check-config >/dev/null

start_pair() {
  local fi1="$1" fi2="$2" bin="${3:-$VEERD_FI_BIN}"
  stop_daemons
  VEER_FI_PQK="$fi1" "$bin" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1.log" 2>&1 &
  PID1="$!"
  VEER_FI_PQK="$fi2" "$bin" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2.log" 2>&1 &
  PID2="$!"
  wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 10
  wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 10
}

# ==============================================================================
# Scenario (1): 10 steady rotations with 0 loss + 0-byte PQ pair-MAC + doctor #17
# ==============================================================================
echo "=== [PQ-1] 10 steady rotations (0 loss) + 0-byte PQ pair-MAC + doctor #17 ==="
wait_wg_ping "$NS1" 10.219.1.2
start_pair "rotate_interval_s=2" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10

psk_s1_start="$(nl_psk_tag "$NS1" wg0)"
start_ab_probe "pq1" 22 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 11 30
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 11 30
finish_ab_probe 1

psk_s1_n1="$(wait_psk_equal "$psk_s1_start")"
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 1 5
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 1 5
wait_metric_ge 19481 'te_wg_pq_kem_us_total' 1 5

# Doctor check #17 (`wg_pq_psk`) must pass on live PQ-protected netns!
"$VEERCTL_BIN" doctor --config "${WORK_DIR}/n1.toml" --netns "$NS1" --no-functional --json > "${WORK_DIR}/doctor-pq.json" || true
python3 - "${WORK_DIR}/doctor-pq.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by_id = {c["id"]: c for c in d["checks"]}
assert "wg_pq_psk" in by_id, f"missing wg_pq_psk check: {list(by_id)}"
assert by_id["wg_pq_psk"]["status"] == "pass", by_id["wg_pq_psk"]
print("  [doctor #17] PASS:", by_id["wg_pq_psk"]["detail"])
PY
echo "  PASS [PQ-1]: >= 10 rotations, 0 loss, PQ pair-MAC active, matching non-zero PSK (${psk_s1_n1})"

# ==============================================================================
# Scenario (2): Install skew 3 s (`delay_install_ms=3000`) with 0 loss
# ==============================================================================
echo "=== [PQ-2] Install skew 3 s (delay_install_ms=3000, 0 loss) ==="
psk_s2_before="$(nl_psk_tag "$NS1" wg0)"
start_pair "" "delay_install_ms=3000,bypass_m1_ratelimit"
start_ab_probe "pq2" 7 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
finish_ab_probe 1
psk_s2_n1="$(wait_psk_equal "$psk_s2_before")"
echo "  PASS [PQ-2]: 3 s install skew committed cleanly with 0 loss (${psk_s2_n1})"

# ==============================================================================
# Scenario (3): M4 drop (`drop_once=M4` -> cached M4 replay) with 0 loss
# ==============================================================================
echo "=== [PQ-3] M4 drop (cached M4 replay on M3 retransmit, 0 loss) ==="
psk_s3_before="$(nl_psk_tag "$NS1" wg0)"
start_pair "" "drop_once=M4,bypass_m1_ratelimit"
start_ab_probe "pq3" 6 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
finish_ab_probe 1
psk_s3_n1="$(wait_psk_equal "$psk_s3_before")"
echo "  PASS [PQ-3]: dropped M4 recovered via cached M4 replay with 0 loss (${psk_s3_n1})"

# ==============================================================================
# Scenario (4): M3 drop (netfilter drops M3 -> ladder rung `prev`, 0 loss)
# ==============================================================================
echo "=== [PQ-4] M3 drop (anti-deadlock ladder rung prev, 0 loss) ==="
start_pair "rotate_interval_s=6,commit_deadline_s=3,ladder_prev_s=11,ladder_zero_s=35" "bypass_m1_ratelimit"
# Wait for rotation #1 so min holds K_cur = PSK_1 and max holds PSK_1.
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
psk_s4_r1="$(nl_psk_tag "$NS1" wg0)"
[[ "$psk_s4_r1" != "ZERO" && "$psk_s4_r1" == "$(nl_psk_tag "$NS2" wg0)" ]] || {
  echo "FAIL [PQ-4]: baseline rotation #1 PSK mismatch" >&2
  exit 1
}

# Drop ONLY M3 frames (60 B UDP payload => IPv4 total length 88 B <= 120 B) on n2!
# M1 fragments are 1232 B and 178 B (> 120 B), so M1/M2 succeed and n1 installs PSK_2 while n2 keeps PSK_1.
ip netns exec "$NS2" nft -f - <<'EOF'
table ip pq_drop_m3 {
  chain input {
    type filter hook input priority 0; policy accept;
    udp dport 52040 meta length <= 120 drop
  }
}
EOF
start_ab_probe "pq4" 13 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="timeout"}' 1 15
wait_metric_ge 19481 'te_wg_pq_ladder_steps_total{rung="prev"}' 1 18
ip netns exec "$NS2" nft delete table ip pq_drop_m3 2>/dev/null || true
finish_ab_probe 1

psk_s4_after_n1="$(nl_psk_tag "$NS1" wg0)"
psk_s4_after_n2="$(nl_psk_tag "$NS2" wg0)"
[[ "$psk_s4_after_n1" == "$psk_s4_r1" && "$psk_s4_after_n2" == "$psk_s4_r1" ]] || {
  echo "FAIL [PQ-4]: ladder rung prev did not restore K_prev ($psk_s4_r1 vs n1=$psk_s4_after_n1 n2=$psk_s4_after_n2)" >&2
  exit 1
}
echo "  PASS [PQ-4]: M3 drop resolved by ladder rung prev back to ${psk_s4_r1} with 0 loss"

# ==============================================================================
# Scenario (5): Single-side veerd restart (pair-MAC classic fallback -> PQ recovery, 0 loss)
# ==============================================================================
echo "=== [PQ-5] Single-side veerd restart (pair-MAC classic fallback -> PQ recovery, 0 loss) ==="
start_pair "rotate_interval_s=7" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 2 8
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 2 8

classic_n1_before="$(prom_val 19481 'te_identity_pair_mac_total{key="classic"}')"
rot_n1_before="$(prom_val 19481 'te_wg_pq_rotations_total{result="ok"}')"

start_ab_probe "pq5" 12 25
# Restart ONLY n2's veerd (kernel wg0 untouched with rotated PSK!).
kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
sleep 0.5
VEER_FI_PQK="bypass_m1_ratelimit" "$VEERD_FI_BIN" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2-restart.log" 2>&1 &
PID2="$!"
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 10
# n1 must detect n2's new boot_epoch and accept classic pair-MAC frames without stalling!
wait_metric_ge 19481 'te_identity_pair_mac_total{key="classic"}' "$((classic_n1_before + 1))" 8
# Next rotation upgrades BOTH sides back to fresh PQ PSK and PQ pair-MAC!
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' "$((rot_n1_before + 1))" 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 1 8
finish_ab_probe 1

psk_s5_n1="$(wait_psk_equal)"
echo "  PASS [PQ-5]: single-side veerd restart fell back to classic pair-MAC and recovered to PQ (${psk_s5_n1}) with 0 loss"

# ==============================================================================
# Scenario (6): Interface re-creation reboot model (zero fallback, degraded_zero -> pq)
# ==============================================================================
echo "=== [PQ-6] Interface re-creation reboot model (zero fallback, degraded_zero -> pq) ==="
start_pair "ladder_prev_s=6,ladder_zero_s=10,ladder_max_zero_s=15" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
psk_s6_before="$(nl_psk_tag "$NS1" wg0)"
[[ "$psk_s6_before" != "ZERO" ]] || { echo "FAIL [PQ-6]: expected non-zero PSK before reboot" >&2; exit 1; }

# Simulate host reboot on n2: stop veerd and delete + recreate wg0 (all-zero PSK in kernel).
kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
PID2=""
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
[[ "$(nl_psk_tag "$NS2" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6]: recreated wg0 not zero" >&2; exit 1; }

# Wait deterministically for n1 to step its anti-deadlock ladder to zero and expose degraded_zero!
wait_metric_ge 19481 'te_wg_pq_ladder_steps_total{rung="zero"}' 1 18
wait_metric_ge 19481 'te_wg_pq_psk_state{state="degraded_zero"}' 1 5
[[ "$(nl_psk_tag "$NS1" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6]: n1 did not install all-zero PSK on rung zero" >&2; exit 1; }

# Bring rebooted n2's veerd online and trigger WireGuard handshake under all-zero PSK -> rotates back to pq!
VEER_FI_PQK="bypass_m1_ratelimit" "$VEERD_FI_BIN" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2-reboot.log" 2>&1 &
PID2="$!"
wait_wg_ping "$NS2" 10.219.1.1

wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 15
lz_final="$(prom_val 19481 'te_wg_pq_ladder_steps_total{rung="zero"}')"
pq1_final="$(prom_val 19481 'te_wg_pq_psk_state{state="pq"}')"
deg1_final="$(prom_val 19481 'te_wg_pq_psk_state{state="degraded_zero"}')"
r2_final="$(prom_val 19482 'te_wg_pq_rotations_total{result="ok"}')"
psk_s6_n1="$(nl_psk_tag "$NS1" wg0)"
psk_s6_n2="$(nl_psk_tag "$NS2" wg0)"

(( lz_final >= 1 )) || { echo "FAIL [PQ-6]: ladder rung zero never fired (lz=${lz_final})" >&2; exit 1; }
[[ "$pq1_final" == "1" && "$deg1_final" == "0" ]] || {
  echo "FAIL [PQ-6]: did not recover to pq state (pq=${pq1_final} deg=${deg1_final})" >&2
  exit 1
}
(( r2_final >= 1 )) || { echo "FAIL [PQ-6]: rebooted n2 did not complete post-recovery rotation (r2=${r2_final})" >&2; exit 1; }
[[ "$psk_s6_n1" != "ZERO" && "$psk_s6_n1" == "$psk_s6_n2" ]] || {
  echo "FAIL [PQ-6]: PSK mismatch after reboot recovery ($psk_s6_n1 / $psk_s6_n2)" >&2
  exit 1
}
start_ab_probe "pq6_post" 3 25
finish_ab_probe 1
echo "  PASS [PQ-6]: reboot zero fallback observed (degraded_zero=1, rung_zero=${lz_final}) and recovered to pq (${psk_s6_n1})"

# ==============================================================================
# Scenario (7): `--rollback` freeze (Invariant S7: never writes PSK)
# ==============================================================================
echo "=== [PQ-7] --rollback freeze (Invariant S7: kernel PSK untouched) ==="
stop_daemons
psk_s7_n1_before="$(nl_psk_tag "$NS1" wg0)"
psk_s7_n2_before="$(nl_psk_tag "$NS2" wg0)"
[[ "$psk_s7_n1_before" != "ZERO" && "$psk_s7_n1_before" == "$psk_s7_n2_before" ]] || {
  echo "FAIL [PQ-7]: expected matching non-zero PSK before rollback" >&2
  exit 1
}
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --rollback >/dev/null
"$VEERD_BIN" --config "${WORK_DIR}/n2.toml" --rollback >/dev/null
psk_s7_n1_after="$(nl_psk_tag "$NS1" wg0)"
psk_s7_n2_after="$(nl_psk_tag "$NS2" wg0)"
[[ "$psk_s7_n1_after" == "$psk_s7_n1_before" && "$psk_s7_n2_after" == "$psk_s7_n2_before" ]] || {
  echo "FAIL [PQ-7]: --rollback mutated kernel PSK ($psk_s7_n1_before -> $psk_s7_n1_after, $psk_s7_n2_before -> $psk_s7_n2_after)" >&2
  exit 1
}
echo "  PASS [PQ-7]: --rollback preserved kernel PSKs byte-for-byte (${psk_s7_n1_after})"

# ==============================================================================
# Root-netns zero-contamination verification
# ==============================================================================
ip netns del "$NS1" 2>/dev/null || true
ip netns del "$NS2" 2>/dev/null || true
snapshot_root_netns "${WORK_DIR}/root-after.txt"
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"; then
  echo "FAIL: host root netns state changed during PQ T2 suite!" >&2
  exit 1
fi
echo "PASS: all 7 T2 PQ scenarios + root-netns zero-contamination passed on $(uname -r)."
