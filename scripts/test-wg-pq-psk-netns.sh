#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Real-kernel T2 integration & fault-injection suite for native `veer-pqk/1` hybrid
# ML-KEM-768 + X25519 WireGuard PSK rotation and 0-byte PQ `veer/v3` pair-MAC
# (`v0.7.0` Wave 2 PR 6 + Gate W2 hardening).
#
# Runs strictly inside ephemeral `srv6-lab-pq-*` network namespaces with ground-truth
# `veer-ab-probe` UDP loss measurement, real Noise_IKpsk2 re-handshake proofs under
# veerd-installed non-zero PSKs, and root-netns zero-contamination snapshot checks.
#
# Scenarios (Plan Section 2.2 + Gate W2 P1-1..P1-7):
#   (1) 10 steady rotations (0 loss) + PQ pair-MAC + doctor #17 + Noise_IKpsk2 re-handshake proof
#   (2) Install skew 3 s (`delay_install_ms=3000`) with 0 loss + re-handshake proof
#   (3) M4 drop (`drop_once=M4` -> cached M4 replay) with 0 loss AND 0 pair-MAC `bad_sig` (P1-5)
#   (4) M3 drop (netfilter M3 drop -> anti-deadlock ladder rung `prev`) with 0 loss
#   (5) Single-side `veerd` restart (both max and min restart -> classic fallback -> PQ recovery, 0 loss)
#   (6a) Reboot model (stopped veerd + recreated wg0 on max -> zero fallback -> `pq`)
#   (6b) Live interface re-creation (`wg-quick down/up` under RUNNING daemons, P1-1 -> 0 external_writer -> `pq`)
#   (6d) Foreign PSK over the zero rung, peer interface down (latches `external_writer`; runs before 6c)
#   (6c) Min reboot / max zero rung (`rung="zero"` on max side -> recovers to `pq`, P1-7)
#   (7) `--rollback` freeze (Invariant S7: kernel PSK byte-identical before and after)
#   (8) Non-fault-inject production `VEERD_BIN` rotation + re-handshake proof (+ optional real 120 s rekey when `PQ_TEST_REAL_120S=1`)
#   (9) Two-transport PQ resilience: primary blackhole (min 150s zero split while max stays PQ) + live primary wg0 re-creation -> 0 bad_sig & transport 2 stays UP (Gate W2 P1-5 & N1)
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
PQ_TEST_REAL_120S="${PQ_TEST_REAL_120S:-0}"
# CI runs the two halves on separate runners. PQ-1..PQ-7 build on each other's kernel state and must stay
# together; PQ-8 re-creates both interfaces, so PQ-8 and PQ-9 can start from a fresh lab.
PQ_GROUP="${PQ_GROUP:-all}"
case "$PQ_GROUP" in
  all | 1-7 | 8-9) ;;
  *) echo "ERROR: PQ_GROUP must be all, 1-7 or 8-9, got '${PQ_GROUP}'" >&2; exit 1 ;;
esac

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

wg_latest_hs() {
  local ns="$1"
  ip netns exec "$ns" wg show wg0 latest-handshakes | awk '{print $2; exit}'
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

wait_metrics_ready() {
  local port="$1" timeout_s="${2:-10}"
  local deadline=$(( $(date +%s) + timeout_s ))
  while (( $(date +%s) <= deadline )); do
    local cur
    cur="$(prom_val "$port" 'te_wg_pq_psk_state{state="pq"}')"
    if [[ "$cur" =~ ^[0-9]+$ ]]; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: timeout waiting for /metrics on port ${port}" >&2
  return 1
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

# Gate W2 P1-7: Prove a brand-new Noise_IKpsk2 handshake completes under the exact veerd-installed
# non-zero PSK (bouncing link down/up clears active session keypairs while preserving kernel PSK).
verify_rehandshake_under_installed_psk() {
  local tag="$1"
  local psk_before hs1_before hs2_before psk_after hs1_after hs2_after attempt
  for attempt in 1 2 3; do
    psk_before="$(wait_psk_equal)"
    hs1_before="$(wg_latest_hs "$NS1")"
    hs2_before="$(wg_latest_hs "$NS2")"
    sleep 1.1
    ip -n "$NS2" link set wg0 down
    ip -n "$NS2" link set wg0 up
    psk_after="$(nl_psk_tag "$NS2" wg0)"
    [[ "$psk_after" != "$psk_before" ]] || break
    # A running veerd may rotate between the two reads (PQ-8). The bounce itself could only clear the
    # key, so another non-zero key means: let the rotation settle and measure again.
    if [[ -z "${PID1:-}" || "$psk_after" == "ZERO" || "$attempt" == 3 ]]; then
      echo "FAIL [${tag}]: link bounce altered kernel PSK (${psk_before} -> ${psk_after})" >&2
      exit 1
    fi
    echo "  [rehandshake:${tag}] veerd rotated during the check, retrying" >&2
    sleep 3
  done
  wait_wg_ping "$NS2" 10.219.1.1
  hs1_after="$(wg_latest_hs "$NS1")"
  hs2_after="$(wg_latest_hs "$NS2")"
  (( hs1_after > hs1_before && hs2_after > hs2_before )) || {
    echo "FAIL [${tag}]: Noise_IKpsk2 re-handshake did not advance under installed PSK (hs1:${hs1_before}->${hs1_after}, hs2:${hs2_before}->${hs2_after})" >&2
    exit 1
  }
  echo "  [rehandshake:${tag}] Noise_IKpsk2 succeeded under veerd-installed PSK ${psk_before} (hs1:${hs1_before}->${hs1_after}, hs2:${hs2_before}->${hs2_after})"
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

echo "=== T2 PQ Suite (kernel $(uname -r), real_120s=${PQ_TEST_REAL_120S}) ==="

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
  if [[ -n "$fi1" ]]; then
    VEER_FI_PQK="$fi1" "$bin" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1.log" 2>&1 &
  else
    "$bin" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1.log" 2>&1 &
  fi
  PID1="$!"
  if [[ -n "$fi2" ]]; then
    VEER_FI_PQK="$fi2" "$bin" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2.log" 2>&1 &
  else
    "$bin" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2.log" 2>&1 &
  fi
  PID2="$!"
  wait_metrics_ready 19481 10
  wait_metrics_ready 19482 10
}

if [[ "$PQ_GROUP" != "8-9" ]]; then
# ==============================================================================
# Scenario (1): 10 steady rotations (0 loss) + PQ pair-MAC + doctor #17 + re-handshake
# ==============================================================================
echo "=== [PQ-1] 10 steady rotations (0 loss) + 0-byte PQ pair-MAC + doctor #17 + re-handshake ==="
wait_wg_ping "$NS1" 10.219.1.2
start_pair "rotate_interval_s=2" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 5
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 5

psk_s1_start="$(wait_psk_equal)"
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
stop_daemons
verify_rehandshake_under_installed_psk "PQ-1"
echo "  PASS [PQ-1]: >= 10 rotations, 0 loss, PQ pair-MAC active, Noise_IKpsk2 re-handshake verified (${psk_s1_n1})"

# ==============================================================================
# Scenario (2): Install skew 3 s (`delay_install_ms=3000`) with 0 loss + re-handshake
# ==============================================================================
echo "=== [PQ-2] Install skew 3 s (delay_install_ms=3000, 0 loss) ==="
psk_s2_before="$(nl_psk_tag "$NS1" wg0)"
start_pair "" "delay_install_ms=3000,bypass_m1_ratelimit"
start_ab_probe "pq2" 7 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
finish_ab_probe 1
psk_s2_n1="$(wait_psk_equal "$psk_s2_before")"
stop_daemons
verify_rehandshake_under_installed_psk "PQ-2"
echo "  PASS [PQ-2]: 3 s install skew committed cleanly with 0 loss (${psk_s2_n1})"

# ==============================================================================
# Scenario (3): M4 drop (`drop_once=M4` -> cached M4 replay) with 0 loss AND 0 bad_sig (P1-5)
# ==============================================================================
echo "=== [PQ-3] M4 drop (cached M4 replay, 0 loss, 0 pair-MAC bad_sig) ==="
psk_s3_before="$(nl_psk_tag "$NS1" wg0)"
start_pair "" "drop_once=M4,bypass_m1_ratelimit"
start_ab_probe "pq3" 6 25
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
finish_ab_probe 1
psk_s3_n1="$(wait_psk_equal "$psk_s3_before")"
bad1="$(prom_val 19481 'te_identity_verify_total{result="bad_sig"}')"
bad2="$(prom_val 19482 'te_identity_verify_total{result="bad_sig"}')"
[[ "$bad1" == "0" && "$bad2" == "0" ]] || {
  echo "FAIL [PQ-3]: lost M4 caused pair-MAC bad_sig (n1=${bad1}, n2=${bad2})" >&2
  exit 1
}
echo "  PASS [PQ-3]: dropped M4 recovered via cached M4 replay with 0 loss & 0 bad_sig (${psk_s3_n1})"

# ==============================================================================
# Scenario (4): M3 drop (netfilter drops M3 -> ladder rung `prev`, 0 loss)
# ==============================================================================
echo "=== [PQ-4] M3 drop (anti-deadlock ladder rung prev, 0 loss) ==="
# Exactly one forced rotation may fall between the baseline and the `prev` rung (11 s after the commit).
# With a 6 s interval, a first rotation delayed by one lost M1 let a second one in and changed the PSK.
start_pair "rotate_interval_s=8,commit_deadline_s=2,ladder_prev_s=11,ladder_zero_s=35" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
psk_s4_r1="$(wait_psk_equal)"

# Drop ONLY M3 frames (60 B UDP payload => IPv4 total length 88 B <= 120 B) on n2!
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
# Scenario (5): Single-side veerd restart (BOTH max restart and min restart, 0 loss)
# ==============================================================================
echo "=== [PQ-5] Single-side veerd restart (max restart + min restart -> classic fallback -> PQ, 0 loss) ==="
start_pair "rotate_interval_s=7" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 2 8
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 2 8

# 5a: Restart max (n2)
classic_n1_before="$(prom_val 19481 'te_identity_pair_mac_total{key="classic"}')"
rot_n1_before="$(prom_val 19481 'te_wg_pq_rotations_total{result="ok"}')"
start_ab_probe "pq5a_max" 11 25
kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
sleep 0.5
VEER_FI_PQK="bypass_m1_ratelimit" "$VEERD_FI_BIN" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2-restart.log" 2>&1 &
PID2="$!"
wait_metrics_ready 19482 10
wait_metric_ge 19481 'te_identity_pair_mac_total{key="classic"}' "$((classic_n1_before + 1))" 8
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' "$((rot_n1_before + 1))" 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 1 8
finish_ab_probe 1

# 5b: Restart min (n1) while max (n2) stays running!
classic_n2_before="$(prom_val 19482 'te_identity_pair_mac_total{key="classic"}')"
rot_n2_before="$(prom_val 19482 'te_wg_pq_rotations_total{result="ok"}')"
start_ab_probe "pq5b_min" 8 25
kill "$PID1" 2>/dev/null || true
wait "$PID1" 2>/dev/null || true
sleep 0.5
VEER_FI_PQK="rotate_interval_s=7" "$VEERD_FI_BIN" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1-restart.log" 2>&1 &
PID1="$!"
wait_metrics_ready 19481 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' "$((rot_n2_before + 1))" 15
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 1 8
finish_ab_probe 1
psk_s5_n1="$(wait_psk_equal)"
echo "  PASS [PQ-5]: both max-side and min-side veerd restarts recovered to PQ (${psk_s5_n1}, classic_n2_pre=${classic_n2_before}) with 0 loss"

# ==============================================================================
# Scenario (6a): Stopped-daemon reboot model on max (zero fallback, degraded_zero -> pq)
# ==============================================================================
echo "=== [PQ-6a] Reboot model on max (zero fallback, degraded_zero -> pq) ==="
start_pair "ladder_prev_s=5,ladder_zero_s=8,ladder_max_zero_s=12" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10

kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
PID2=""
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
[[ "$(nl_psk_tag "$NS2" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6a]: recreated wg0 not zero" >&2; exit 1; }

wait_metric_ge 19481 'te_wg_pq_ladder_steps_total{rung="zero"}' 1 15
wait_metric_ge 19481 'te_wg_pq_psk_state{state="degraded_zero"}' 1 5
[[ "$(nl_psk_tag "$NS1" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6a]: n1 did not install all-zero PSK" >&2; exit 1; }

VEER_FI_PQK="bypass_m1_ratelimit" "$VEERD_FI_BIN" --config "${WORK_DIR}/n2.toml" >"${WORK_DIR}/n2-reboot.log" 2>&1 &
PID2="$!"
wait_wg_ping "$NS2" 10.219.1.1
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 15
psk_s6a="$(wait_psk_equal)"
echo "  PASS [PQ-6a]: max reboot zero fallback observed and recovered to pq (${psk_s6a})"

# ==============================================================================
# Scenario (6b): Gate W2 P1-1: live wg0 re-creation under RUNNING veerd daemons!
# ==============================================================================
echo "=== [PQ-6b] Live wg0 re-creation under RUNNING veerd daemons (Gate W2 P1-1) ==="
start_pair "ladder_prev_s=5,ladder_zero_s=8,ladder_max_zero_s=12" "bypass_m1_ratelimit,ladder_max_zero_s=12"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10
psk_s6b_before="$(wait_psk_equal)"

# Delete and recreate wg0 on max (n2) WITHOUT restarting n2's veerd!
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
wait_metric_ge 19482 'te_wg_pq_psk_state{state="degraded_zero"}' 1 8
wait_metric_ge 19481 'te_wg_pq_ladder_steps_total{rung="zero"}' 1 16
wait_wg_ping "$NS2" 10.219.1.1
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 2 15
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 2 15
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 10
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 10
ext2="$(prom_val 19482 'te_wg_pq_rotations_total{result="external_writer"}')"
[[ "$ext2" == "0" ]] || { echo "FAIL [PQ-6b]: live interface re-creation tripped external_writer=${ext2}" >&2; exit 1; }
psk_s6b_after="$(wait_psk_equal "$psk_s6b_before")"
# Confirm pair-MAC still works cleanly after live interface re-creation!
pq_cur_n1_pre="$(prom_val 19481 'te_identity_pair_mac_total{key="pq_cur"}')"
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' "$((pq_cur_n1_pre + 2))" 6
echo "  PASS [PQ-6b]: live wg0 re-creation under running veerd recovered to pq (${psk_s6b_after}, external_writer=0)"

# ==============================================================================
# Scenario (6d): foreign PSK written over the zero rung, before any new handshake
# ==============================================================================
echo "=== [PQ-6d] Foreign PSK after the zero rung -> external_writer latch ==="
start_pair "ladder_prev_s=5,ladder_zero_s=8,ladder_max_zero_s=12" "bypass_m1_ratelimit"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10

kill "$PID2" 2>/dev/null || true
wait "$PID2" 2>/dev/null || true
PID2=""
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
# n2 must not answer: a handshake under two zero PSKs would reset n1's ladder, and the ladder's own
# external-writer check would then latch the key with or without the poll.
ip -n "$NS2" link set wg0 down

wait_metric_ge 19481 'te_wg_pq_ladder_steps_total{rung="zero"}' 1 15
wait_metric_ge 19481 'te_wg_pq_psk_state{state="degraded_zero"}' 1 5
[[ "$(prom_val 19481 'te_wg_pq_rotations_total{result="external_writer"}')" == "0" ]] || { echo "FAIL [PQ-6d]: latched before the foreign write" >&2; exit 1; }
hs_s6d="$(wg_latest_hs "$NS1")"
wg genpsk | ip netns exec "$NS1" wg set wg0 peer "$WG2_PUB" preshared-key /dev/stdin
psk_s6d="$(nl_psk_tag "$NS1" wg0)"
[[ "$psk_s6d" != "ZERO" ]] || { echo "FAIL [PQ-6d]: foreign PSK not installed" >&2; exit 1; }
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="external_writer"}' 1 5
[[ "$(wg_latest_hs "$NS1")" == "$hs_s6d" ]] || { echo "FAIL [PQ-6d]: a handshake completed, the latch proves nothing" >&2; exit 1; }
[[ "$(prom_val 19481 'te_wg_pq_psk_state{state="degraded_zero"}')" == "0" ]] || { echo "FAIL [PQ-6d]: latched peer still counted degraded_zero" >&2; exit 1; }
sleep 3
[[ "$(nl_psk_tag "$NS1" wg0)" == "$psk_s6d" ]] || { echo "FAIL [PQ-6d]: foreign PSK was overwritten" >&2; exit 1; }
# Later scenarios need both interfaces free of the foreign key.
stop_daemons
create_wg_iface "$NS1" "${WORK_DIR}/wg1.key" 51941 "$WG2_PUB" "198.51.100.2:51942" "10.219.1.1/30"
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
wait_wg_ping "$NS1" 10.219.1.2
echo "  PASS [PQ-6d]: foreign PSK over the zero rung latched external_writer and was kept"

# ==============================================================================
# Scenario (6c): Min reboot -> max-side zero rung (`ladder_max_zero_s`, Gate W2 P1-7)
# ==============================================================================
echo "=== [PQ-6c] Min reboot -> max-side zero rung -> recovery to pq ==="
start_pair "ladder_prev_s=5,ladder_zero_s=8,ladder_max_zero_s=12" "bypass_m1_ratelimit,ladder_max_zero_s=9"
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 10
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 10

kill "$PID1" 2>/dev/null || true
wait "$PID1" 2>/dev/null || true
PID1=""
create_wg_iface "$NS1" "${WORK_DIR}/wg1.key" 51941 "$WG2_PUB" "198.51.100.2:51942" "10.219.1.1/30"
[[ "$(nl_psk_tag "$NS1" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6c]: recreated n1 wg0 not zero" >&2; exit 1; }

wait_metric_ge 19482 'te_wg_pq_ladder_steps_total{rung="zero"}' 1 16
wait_metric_ge 19482 'te_wg_pq_psk_state{state="degraded_zero"}' 1 5
[[ "$(nl_psk_tag "$NS2" wg0)" == "ZERO" ]] || { echo "FAIL [PQ-6c]: max did not install all-zero PSK" >&2; exit 1; }

VEER_FI_PQK="ladder_prev_s=5,ladder_zero_s=8" "$VEERD_FI_BIN" --config "${WORK_DIR}/n1.toml" >"${WORK_DIR}/n1-reboot.log" 2>&1 &
PID1="$!"
wait_wg_ping "$NS1" 10.219.1.2
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 15
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 15
psk_s6c="$(wait_psk_equal)"
echo "  PASS [PQ-6c]: min reboot triggered max zero rung and recovered to pq (${psk_s6c})"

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
  echo "FAIL [PQ-7]: --rollback mutated kernel PSK" >&2
  exit 1
}
echo "  PASS [PQ-7]: --rollback preserved kernel PSKs byte-for-byte (${psk_s7_n1_after})"

fi # PQ_GROUP 1-7

if [[ "$PQ_GROUP" != "1-7" ]]; then
# ==============================================================================
# Scenario (8): Production non-fault-inject VEERD_BIN (+ real 120 s rekey when PQ_TEST_REAL_120S=1)
# ==============================================================================
echo "=== [PQ-8] Production non-fault-inject VEERD_BIN rotation + Noise_IKpsk2 re-handshake (real_120s=${PQ_TEST_REAL_120S}) ==="
create_wg_iface "$NS1" "${WORK_DIR}/wg1.key" 51941 "$WG2_PUB" "198.51.100.2:51942" "10.219.1.1/30"
create_wg_iface "$NS2" "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30"
# Gate W2 P1-7: Observe mode must report peers_pq == 0 (never overstate protection).
"$VEERD_BIN" --config "${WORK_DIR}/n1.toml" --mode observe >"${WORK_DIR}/n1-obs.log" 2>&1 &
PID1="$!"
wait_metrics_ready 19481 10
obs_pq="$(prom_val 19481 'te_wg_pq_psk_state{state="pq"}')"
[[ "$obs_pq" == "0" ]] || { echo "FAIL [PQ-8]: observe mode reported peers_pq=${obs_pq}" >&2; exit 1; }
stop_daemons
# Start production VEERD_BIN in apply mode -> initial handshake triggers rotation #1!
start_pair "" "" "$VEERD_BIN"
wait_wg_ping "$NS1" 10.219.1.2
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 1 12
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 1 12
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 5
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 5
psk_prod_1="$(wait_psk_equal)"
verify_rehandshake_under_installed_psk "PQ-8-prod"
# Re-handshake advanced latest-handshakes -> production VEERD_BIN automatically commits rotation #2!
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 2 12
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 2 12
psk_prod_2="$(wait_psk_equal "$psk_prod_1")"
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 2 8

if [[ "$PQ_TEST_REAL_120S" == "1" ]]; then
  echo "  [PQ-8] Waiting for natural kernel WireGuard REKEY_AFTER_TIME=120s with live veer-ab-probe traffic..."
  hs_pre_120="$(wg_latest_hs "$NS1")"
  start_ab_probe "pq8_rekey120" 132 10
  wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 3 145
  wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 3 145
  finish_ab_probe 1
  hs_post_120="$(wg_latest_hs "$NS1")"
  psk_prod_3="$(wait_psk_equal "$psk_prod_2")"
  (( hs_post_120 > hs_pre_120 )) || {
    echo "FAIL [PQ-8]: natural 120s rekey did not advance latest-handshakes (${hs_pre_120} -> ${hs_post_120})" >&2
    exit 1
  }
  echo "  PASS [PQ-8]: production VEERD_BIN completed natural 120 s WireGuard rekey with 0 loss (${psk_prod_2} -> ${psk_prod_3})"
else
  echo "  PASS [PQ-8]: production VEERD_BIN verified rotation + Noise_IKpsk2 re-handshake (${psk_prod_1} -> ${psk_prod_2})"
fi

# ==============================================================================
# Scenario (9): Two-transport PQ resilience (primary blackhole split + live wg0 re-creation)
# Gate W2 Re-Audit P1-5 & N1: healthy transport 2 keeps 0 bad_sig and 0 neighbor-down!
# ==============================================================================
echo "=== [PQ-9] Two-transport PQ resilience: primary blackhole + live primary wg0 re-creation ==="
stop_daemons
# Add second underlay veth-u2 + secondary WireGuard transport wg1 (tx_id=2).
ip -n "$NS1" link del veth-u2 2>/dev/null || true
ip -n "$NS1" link add veth-u2 type veth peer name veth-u2 netns "$NS2"
ip -n "$NS1" addr add 198.51.100.5/30 dev veth-u2
ip -n "$NS2" addr add 198.51.100.6/30 dev veth-u2
ip -n "$NS1" link set veth-u2 up
ip -n "$NS2" link set veth-u2 up

wg genkey > "${WORK_DIR}/wg1b.key"
wg pubkey < "${WORK_DIR}/wg1b.key" > "${WORK_DIR}/wg1b.pub"
wg genkey > "${WORK_DIR}/wg2b.key"
wg pubkey < "${WORK_DIR}/wg2b.key" > "${WORK_DIR}/wg2b.pub"
chmod 600 "${WORK_DIR}/wg1b.key" "${WORK_DIR}/wg2b.key"
WG1B_PUB="$(cat "${WORK_DIR}/wg1b.pub")"
WG2B_PUB="$(cat "${WORK_DIR}/wg2b.pub")"

create_wg_dev() {
  local ns="$1" dev="$2" keyf="$3" lport="$4" peer_pub="$5" peer_ep="$6" local_cidr="$7" allowed="$8"
  local priv_key
  priv_key="$(cat "$keyf")"
  ip -n "$ns" link del "$dev" 2>/dev/null || true
  ip -n "$ns" link add "$dev" type wireguard
  ip -n "$ns" addr add "$local_cidr" dev "$dev"
  printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n' \
    "$priv_key" "$lport" "$peer_pub" "$peer_ep" "$allowed" \
    | ip netns exec "$ns" wg setconf "$dev" /dev/stdin
  ip -n "$ns" link set "$dev" up
}

create_wg_dev "$NS1" wg0 "${WORK_DIR}/wg1.key" 51941 "$WG2_PUB" "198.51.100.2:51942" "10.219.1.1/30" "10.219.1.0/30"
create_wg_dev "$NS2" wg0 "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30" "10.219.1.0/30"
create_wg_dev "$NS1" wg1 "${WORK_DIR}/wg1b.key" 51943 "$WG2B_PUB" "198.51.100.6:51944" "10.219.2.1/30" "10.219.2.0/30"
create_wg_dev "$NS2" wg1 "${WORK_DIR}/wg2b.key" 51944 "$WG1B_PUB" "198.51.100.5:51943" "10.219.2.2/30" "10.219.2.0/30"
wait_wg_ping "$NS1" 10.219.1.2
wait_wg_ping "$NS1" 10.219.2.2

write_dual_tx_cfg() {
  local idx="$1" peer_idx="$2" ns="$3" mport="$4" l1="$5" r1="$6" p1="$7" l2="$8" r2="$9" p2="${10}"
  cat > "${WORK_DIR}/n${idx}-2tx.toml" <<EOF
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
local_addr = "${l1}"
remote_addr = "${r1}"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "${p1}"
transport_mode = "failover"
[[probe.adjacencies.transports]]
id = 2
name = "tx2"
iface = "wg1"
local_addr = "${l2}"
remote_addr = "${r2}"
configured_mtu = 1420
capacity_mbps = 100.0
wg_public_key = "${p2}"
EOF
}

write_dual_tx_cfg 1 2 "$NS1" 19481 "10.219.1.1" "10.219.1.2" "$WG2_PUB" "10.219.2.1" "10.219.2.2" "$WG2B_PUB"
write_dual_tx_cfg 2 1 "$NS2" 19482 "10.219.1.2" "10.219.1.1" "$WG1_PUB" "10.219.2.2" "10.219.2.1" "$WG1B_PUB"

# Run with staggered zero rungs: min steps at 11 s while max stays PQ until 35 s -> 24 s split window!
VEER_FI_PQK="ladder_prev_s=8,ladder_zero_s=11,ladder_max_zero_s=35" \
  "$VEERD_FI_BIN" --config "${WORK_DIR}/n1-2tx.toml" >"${WORK_DIR}/n1-2tx.log" 2>&1 &
PID1="$!"
VEER_FI_PQK="bypass_m1_ratelimit,ladder_max_zero_s=35" \
  "$VEERD_FI_BIN" --config "${WORK_DIR}/n2-2tx.toml" >"${WORK_DIR}/n2-2tx.log" 2>&1 &
PID2="$!"
wait_metrics_ready 19481 10
wait_metrics_ready 19482 10
wait_metric_ge 19481 'te_wg_pq_rotations_total{result="ok"}' 2 12
wait_metric_ge 19482 'te_wg_pq_rotations_total{result="ok"}' 2 12
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' 4 8
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' 4 8
# A frame sent with the classic key just before the first commit can wait in another receive queue
# and be handled after the first PQ frame, which rejects it. From here on nothing may be rejected.
bad1_base="$(prom_val 19481 'te_identity_verify_total{result="bad_sig"}')"
bad2_base="$(prom_val 19482 'te_identity_verify_total{result="bad_sig"}')"
[[ "$bad1_base" =~ ^[0-2]$ && "$bad2_base" =~ ^[0-2]$ ]] || {
  echo "FAIL [PQ-9]: first PQ rotation caused bad_sig (n1=${bad1_base}, n2=${bad2_base})" >&2
  exit 1
}

# Step A: Blackhole primary underlay veth-u while transport 2 (wg1) stays healthy!
ip netns exec "$NS2" nft -f - <<'EOF'
table ip pq9_blackhole_pri {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "veth-u" drop
  }
}
EOF
# Wait for min (n1) to step wg0 to zero while max (n2) is STILL on PQ!
wait_metric_ge 19481 'te_wg_pq_psk_state{state="degraded_zero"}' 1 14
n2_deg_during_split="$(prom_val 19482 'te_wg_pq_psk_state{state="degraded_zero"}')"
[[ "$n2_deg_during_split" == "0" ]] || {
  echo "FAIL [PQ-9]: expected n2 still PQ during split window, got degraded_zero=${n2_deg_during_split}" >&2
  exit 1
}
# Confirm BOTH directions keep verifying under PqCur over transport 2 with 0 bad_sig and wg1 UP!
pq1_split_pre="$(prom_val 19481 'te_identity_pair_mac_total{key="pq_cur"}')"
pq2_split_pre="$(prom_val 19482 'te_identity_pair_mac_total{key="pq_cur"}')"
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' "$((pq1_split_pre + 4))" 6
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' "$((pq2_split_pre + 4))" 6
bad1_split="$(prom_val 19481 'te_identity_verify_total{result="bad_sig"}')"
bad2_split="$(prom_val 19482 'te_identity_verify_total{result="bad_sig"}')"
[[ "$bad1_split" == "$bad1_base" && "$bad2_split" == "$bad2_base" ]] || {
  echo "FAIL [PQ-9]: degraded_zero split caused bad_sig (n1=${bad1_base}->${bad1_split}, n2=${bad2_base}->${bad2_split})" >&2
  exit 1
}

# Step B: Remove blackhole, then live-recreate primary wg0 on n2 under running daemons (N1)!
n2_ok_pre="$(prom_val 19482 'te_wg_pq_rotations_total{result="ok"}')"
ip netns exec "$NS2" nft delete table ip pq9_blackhole_pri 2>/dev/null || true
create_wg_dev "$NS2" wg0 "${WORK_DIR}/wg2.key" 51942 "$WG1_PUB" "198.51.100.1:51941" "10.219.1.2/30" "10.219.1.0/30"
# n1 is already on the zero PSK, so a new rotation can commit before n2 polls the new interface. n2 then
# never reports degraded_zero; the higher rotation count shows the same recovery.
for _ in {1..32}; do
  n2_deg_re="$(prom_val 19482 'te_wg_pq_psk_state{state="degraded_zero"}')"
  n2_ok_re="$(prom_val 19482 'te_wg_pq_rotations_total{result="ok"}')"
  (( n2_deg_re >= 1 || n2_ok_re > n2_ok_pre )) && break
  sleep 0.25
done
(( n2_deg_re >= 1 || n2_ok_re > n2_ok_pre )) || {
  echo "FAIL [PQ-9]: n2 neither fell back to zero nor rotated after wg0 re-creation (degraded_zero=${n2_deg_re}, ok=${n2_ok_pre}->${n2_ok_re})" >&2
  exit 1
}
pq1_re_pre="$(prom_val 19481 'te_identity_pair_mac_total{key="pq_cur"}')"
pq2_re_pre="$(prom_val 19482 'te_identity_pair_mac_total{key="pq_cur"}')"
wait_metric_ge 19481 'te_identity_pair_mac_total{key="pq_cur"}' "$((pq1_re_pre + 4))" 6
wait_metric_ge 19482 'te_identity_pair_mac_total{key="pq_cur"}' "$((pq2_re_pre + 4))" 6
bad1_re="$(prom_val 19481 'te_identity_verify_total{result="bad_sig"}')"
bad2_re="$(prom_val 19482 'te_identity_verify_total{result="bad_sig"}')"
[[ "$bad1_re" == "$bad1_base" && "$bad2_re" == "$bad2_base" ]] || {
  echo "FAIL [PQ-9]: live primary wg0 re-creation caused bad_sig (n1=${bad1_base}->${bad1_re}, n2=${bad2_base}->${bad2_re})" >&2
  exit 1
}
# Verify transport 2 link is NOT down on either node (te_transport_link_down == 0)!
tx2_down_1="$(prom_val 19481 'te_transport_link_down{peer="2",transport="2",iface="wg1",underlay="unknown"}')"
tx2_down_2="$(prom_val 19482 'te_transport_link_down{peer="1",transport="2",iface="wg1",underlay="unknown"}')"
[[ "$tx2_down_1" == "0" && "$tx2_down_2" == "0" ]] || {
  echo "FAIL [PQ-9]: transport 2 went down during primary fault/re-creation (n1=${tx2_down_1}, n2=${tx2_down_2})" >&2
  exit 1
}
# Primary wg0 recovers cleanly back to pq with external_writer == 0!
wait_wg_ping "$NS2" 10.219.1.1
psk_pq9_wg0="$(wait_psk_equal)"
wait_metric_ge 19481 'te_wg_pq_psk_state{state="pq"}' 1 15
wait_metric_ge 19482 'te_wg_pq_psk_state{state="pq"}' 1 15
ext_pq9="$(prom_val 19482 'te_wg_pq_rotations_total{result="external_writer"}')"
[[ "$ext_pq9" == "0" ]] || { echo "FAIL [PQ-9]: external_writer=${ext_pq9}" >&2; exit 1; }
echo "  PASS [PQ-9]: two-transport PQ survived primary blackhole split & live wg0 re-creation with 0 bad_sig, tx2 UP, and full recovery (${psk_pq9_wg0})"

fi # PQ_GROUP 8-9

# ==============================================================================
# Root-netns zero-contamination verification
# ==============================================================================
stop_daemons
ip netns del "$NS1" 2>/dev/null || true
ip netns del "$NS2" 2>/dev/null || true
snapshot_root_netns "${WORK_DIR}/root-after.txt"
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt"; then
  echo "FAIL: host root netns state changed during PQ T2 suite!" >&2
  exit 1
fi
echo "PASS: all Gate W2 T2 PQ scenarios (group=${PQ_GROUP}, of PQ-1..PQ-9) + root-netns zero-contamination passed on $(uname -r)."
