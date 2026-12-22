#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Wave 2 PR 4 PQ Stage 0 Kernel Verification Harness (`PQ0-1` .. `PQ0-5`).
#
# Validates Linux kernel `wireguard` preshared-key semantics required by `veer-pqk/1`
# strictly inside ephemeral `srv6-lab-pq-*` network namespaces. Host root netns routes,
# rules, nftables ruleset, and `net.netfilter.nf_hooks_lwtunnel` are snapshotted before
# and after and MUST be byte-for-byte identical.
#
# Usage:
#   sudo ./scripts/lab/stage0-pq.sh --out /tmp/stage0-pq-out --host-tag dual-xeon-k7.0
set -euo pipefail

OUT_DIR=""
HOST_TAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --host-tag) HOST_TAG="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$OUT_DIR" || -z "$HOST_TAG" ]]; then
  echo "Usage: $0 --out <dir> --host-tag <tag>" >&2
  exit 2
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: must run as root." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
umask 077
WORK_DIR="$(mktemp -d /tmp/veer-stage0-pq.XXXXXX)"
chmod 700 "$WORK_DIR"

NS_A="srv6-lab-pq-a"
NS_B="srv6-lab-pq-b"

cleanup_all() {
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup_all EXIT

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

RESULTS_JSONL="${WORK_DIR}/results.jsonl"
: > "$RESULTS_JSONL"
record_case() {
  local id="$1" status="$2" metrics_json="$3"
  printf '{"id":"%s","status":"%s","metrics":%s}\n' "$id" "$status" "$metrics_json" >> "$RESULTS_JSONL"
  echo "  [${status}] ${id}: ${metrics_json}"
}

KREL="$(uname -r)"
echo "=== PQ Stage 0 (${HOST_TAG}, kernel ${KREL}) ==="

# Ensure wireguard module is loaded BEFORE taking root snapshot so module autoloading cannot
# introduce noise into the root netns check.
modprobe wireguard 2>/dev/null || true
ip netns del "$NS_A" 2>/dev/null || true
ip netns del "$NS_B" 2>/dev/null || true

snapshot_root_netns "${WORK_DIR}/root-before.txt"

# Helper: build fresh 2-node netns underlay + WireGuard pair (wg0).
setup_wg_pair() {
  local psk_a_file="${1:-}"
  local psk_b_file="${2:-}"
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
  ip netns add "$NS_A"
  ip netns add "$NS_B"
  ip -n "$NS_A" link set lo up
  ip -n "$NS_B" link set lo up
  ip -n "$NS_A" link add veth-pq type veth peer name veth-pq netns "$NS_B"
  ip -n "$NS_A" addr add 198.51.100.1/30 dev veth-pq
  ip -n "$NS_B" addr add 198.51.100.2/30 dev veth-pq
  ip -n "$NS_A" link set veth-pq up
  ip -n "$NS_B" link set veth-pq up

  wg genkey > "${WORK_DIR}/a.key"
  wg pubkey < "${WORK_DIR}/a.key" > "${WORK_DIR}/a.pub"
  wg genkey > "${WORK_DIR}/b.key"
  wg pubkey < "${WORK_DIR}/b.key" > "${WORK_DIR}/b.pub"
  chmod 600 "${WORK_DIR}/a.key" "${WORK_DIR}/b.key"
  PUB_A="$(cat "${WORK_DIR}/a.pub")"
  PUB_B="$(cat "${WORK_DIR}/b.pub")"

  ip -n "$NS_A" link add wg0 type wireguard
  ip -n "$NS_B" link add wg0 type wireguard
  ip -n "$NS_A" addr add 10.219.0.1/30 dev wg0
  ip -n "$NS_B" addr add 10.219.0.2/30 dev wg0

  if [[ -n "$psk_a_file" ]]; then
    ip netns exec "$NS_A" wg set wg0 listen-port 51991 private-key "${WORK_DIR}/a.key" \
      peer "$PUB_B" endpoint 198.51.100.2:51992 allowed-ips 10.219.0.0/30 preshared-key "$psk_a_file"
  else
    ip netns exec "$NS_A" wg set wg0 listen-port 51991 private-key "${WORK_DIR}/a.key" \
      peer "$PUB_B" endpoint 198.51.100.2:51992 allowed-ips 10.219.0.0/30
  fi

  if [[ -n "$psk_b_file" ]]; then
    ip netns exec "$NS_B" wg set wg0 listen-port 51992 private-key "${WORK_DIR}/b.key" \
      peer "$PUB_A" endpoint 198.51.100.1:51991 allowed-ips 10.219.0.0/30 preshared-key "$psk_b_file"
  else
    ip netns exec "$NS_B" wg set wg0 listen-port 51992 private-key "${WORK_DIR}/b.key" \
      peer "$PUB_A" endpoint 198.51.100.1:51991 allowed-ips 10.219.0.0/30
  fi

  ip -n "$NS_A" link set wg0 up
  ip -n "$NS_B" link set wg0 up
}

wg_latest_hs() {
  local ns="$1"
  ip netns exec "$ns" wg show wg0 latest-handshakes | awk '{print $2; exit}'
}

# Helper: read WGPEER_A_PRESHARED_KEY directly via Linux NETLINK_GENERIC WG_CMD_GET_DEVICE
# and compare against expected file (or "ZERO") without printing key material.
nl_verify_psk() {
  local ns="$1" ifname="$2" expected_mode="$3"
  ip netns exec "$ns" python3 - "$ifname" "$expected_mode" <<'PY'
import base64, socket, struct, sys

ifname, mode = sys.argv[1], sys.argv[2]
if mode == "ZERO":
    expected = b"\x00" * 32
else:
    expected = base64.b64decode(open(mode, "r").read().strip())
assert len(expected) == 32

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

def align4(n):
    return (n + 3) & ~3

def nla(t, payload):
    ln = 4 + len(payload)
    return struct.pack("HH", ln, t) + payload + b"\x00" * (align4(ln) - ln)

def parse_nlas(data):
    out = []
    off = 0
    while off + 4 <= len(data):
        ln, t = struct.unpack_from("HH", data, off)
        if ln < 4 or off + ln > len(data):
            break
        out.append((t & 0x3fff, data[off + 4 : off + ln]))
        off += align4(ln)
    return out

s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
s.settimeout(3.0)
s.bind((0, 0))

# Resolve "wireguard" genl family id
body = nla(CTRL_ATTR_FAMILY_NAME, b"wireguard\x00")
hdr = struct.pack("IHHIIBBH", 20 + len(body), GENL_ID_CTRL, NLM_F_REQUEST, 1, 0, CTRL_CMD_GETFAMILY, 1, 0)
s.send(hdr + body)
resp = s.recv(16384)
fam_id = None
for t, v in parse_nlas(resp[20:]):
    if t == CTRL_ATTR_FAMILY_ID and len(v) == 2:
        fam_id = struct.unpack("H", v)[0]
assert fam_id is not None, "wireguard genl family not found"

# Dump wg0 device
body = nla(WGDEVICE_A_IFNAME, ifname.encode() + b"\x00")
hdr = struct.pack("IHHIIBBH", 20 + len(body), fam_id, NLM_F_REQUEST | NLM_F_DUMP, 2, 0, WG_CMD_GET_DEVICE, 1, 0)
s.send(hdr + body)

psk_found = None
done = False
while not done:
    buf = s.recv(65536)
    off = 0
    while off + 16 <= len(buf):
        mlen, mtype, mflags, mseq, mpid = struct.unpack_from("IHHII", buf, off)
        if mlen < 16 or off + mlen > len(buf):
            break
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
                                psk_found = pv
        off += align4(mlen)
s.close()
assert psk_found is not None, "WGPEER_A_PRESHARED_KEY missing from dump"
eq = (psk_found == expected)
print("MATCH" if eq else "MISMATCH")
sys.exit(0 if eq else 1)
PY
}

wg genpsk > "${WORK_DIR}/psk1"
wg genpsk > "${WORK_DIR}/psk2"
wg genpsk > "${WORK_DIR}/psk_mismatch"
chmod 600 "${WORK_DIR}/psk1" "${WORK_DIR}/psk2" "${WORK_DIR}/psk_mismatch"

# ===========================================================================
# PQ0-1: Mid-session PSK change loses 0 packets (current keypairs unaffected)
# ===========================================================================
setup_wg_pair "" ""
ip netns exec "$NS_A" ping -c 3 -i 0.1 -W 1 10.219.0.2 >/dev/null
hs_a0="$(wg_latest_hs "$NS_A")"
hs_b0="$(wg_latest_hs "$NS_B")"

# Start UDP stream: 200 packets @ 50 pps (4.0 s); rotate A at +1.0s, B at +1.8s.
ip netns exec "$NS_B" python3 - "${WORK_DIR}/pq01_rx.txt" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.219.0.2", 19501))
s.settimeout(0.5)
seen = set()
t_end = time.monotonic() + 5.5
while time.monotonic() < t_end:
    try:
        data, _ = s.recvfrom(256)
        if len(data) >= 4:
            seen.add(int.from_bytes(data[:4], "big"))
            if len(seen) >= 200:
                break
    except socket.timeout:
        pass
s.close()
open(sys.argv[1], "w").write(str(len(seen)))
PY
RX_PID=$!
sleep 0.1

ip netns exec "$NS_A" python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for seq in range(200):
    s.sendto(seq.to_bytes(4, "big") + b"P" * 60, ("10.219.0.2", 19501))
    time.sleep(0.02)
s.close()
PY
TX_PID=$!

sleep 1.0
ip netns exec "$NS_A" wg set wg0 peer "$PUB_B" preshared-key "${WORK_DIR}/psk1"
sleep 0.8
ip netns exec "$NS_B" wg set wg0 peer "$PUB_A" preshared-key "${WORK_DIR}/psk1"
wait "$TX_PID"
wait "$RX_PID"
pq01_rx="$(cat "${WORK_DIR}/pq01_rx.txt")"
if [[ "$hs_a0" -gt 0 && "$hs_b0" -gt 0 && "$pq01_rx" -eq 200 ]]; then
  record_case "PQ0-1" "PASS" "{\"sent\":200,\"received\":${pq01_rx},\"lost\":$((200 - pq01_rx)),\"install_skew_ms\":800}"
else
  record_case "PQ0-1" "FAIL" "{\"sent\":200,\"received\":${pq01_rx},\"hs_a0\":${hs_a0},\"hs_b0\":${hs_b0}}"
fi

# ===========================================================================
# PQ0-4: WGPEER_A_PRESHARED_KEY read-back under CAP_NET_ADMIN
# ===========================================================================
pq04_nl="$(nl_verify_psk "$NS_A" wg0 "${WORK_DIR}/psk1" || true)"
pq04_wg_present="$(ip netns exec "$NS_A" wg show wg0 preshared-keys | awk '{print ($2 != "(none)" && length($2) == 44) ? "1" : "0"; exit}')"
if [[ "$pq04_nl" == "MATCH" && "$pq04_wg_present" == "1" ]]; then
  record_case "PQ0-4" "PASS" "{\"netlink_readback_match\":true,\"wg_cli_present\":true}"
else
  record_case "PQ0-4" "FAIL" "{\"netlink_readback_match\":false,\"nl\":\"${pq04_nl}\",\"wg_cli_present\":${pq04_wg_present}}"
fi

# ===========================================================================
# PQ0-2 (Part B): Established session keeps carrying traffic after one-sided PSK mismatch
# ===========================================================================
ip netns exec "$NS_A" wg set wg0 peer "$PUB_B" preshared-key "${WORK_DIR}/psk_mismatch"
sleep 1.0
ip netns exec "$NS_B" python3 - "${WORK_DIR}/pq02_old_rx.txt" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.219.0.2", 19502))
s.settimeout(0.5)
seen = set()
t_end = time.monotonic() + 3.0
while time.monotonic() < t_end:
    try:
        data, _ = s.recvfrom(256)
        if len(data) >= 4:
            seen.add(int.from_bytes(data[:4], "big"))
            if len(seen) >= 50:
                break
    except socket.timeout:
        pass
s.close()
open(sys.argv[1], "w").write(str(len(seen)))
PY
RX2_PID=$!
sleep 0.1
ip netns exec "$NS_A" python3 - <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for seq in range(50):
    s.sendto(seq.to_bytes(4, "big") + b"M" * 60, ("10.219.0.2", 19502))
    time.sleep(0.02)
s.close()
PY
wait "$RX2_PID"
pq02_old_rx="$(cat "${WORK_DIR}/pq02_old_rx.txt")"

# ===========================================================================
# PQ0-2 (Part A) & PQ0-3: Fresh mismatch fails handshake; measure responder tv_sec
# ===========================================================================
# Also test established responder tv_sec when initiator resets its interface with mismatched PSK!
hs_b_before_reinit="$(wg_latest_hs "$NS_B")"
sleep 2
# Recreate A's wg0 with mismatched PSK so A has no session and must initiate fresh handshake to B
# while B still holds its established handshake timestamp `hs_b_before_reinit`.
ip -n "$NS_A" link del wg0
ip -n "$NS_A" link add wg0 type wireguard
ip -n "$NS_A" addr add 10.219.0.1/30 dev wg0
ip netns exec "$NS_A" wg set wg0 listen-port 51991 private-key "${WORK_DIR}/a.key" \
  peer "$PUB_B" endpoint 198.51.100.2:51992 allowed-ips 10.219.0.0/30 preshared-key "${WORK_DIR}/psk_mismatch"
ip -n "$NS_A" link set wg0 up

set +e
ip netns exec "$NS_A" ping -c 4 -i 1 -W 1 10.219.0.2 >/dev/null 2>&1
pq02_mis_ping_rc=$?
set -e
hs_a_after_mis="$(wg_latest_hs "$NS_A")"
hs_b_after_reinit="$(wg_latest_hs "$NS_B")"

# Also check fresh-pair responder tv_sec under PSK mismatch (no prior session on either side).
setup_wg_pair "${WORK_DIR}/psk1" "${WORK_DIR}/psk2"
set +e
ip netns exec "$NS_A" ping -c 4 -i 1 -W 1 10.219.0.2 >/dev/null 2>&1
pq02_fresh_rc=$?
set -e
hs_a_fresh="$(wg_latest_hs "$NS_A")"
hs_b_fresh="$(wg_latest_hs "$NS_B")"

if [[ "$pq02_old_rx" -eq 50 && "$pq02_mis_ping_rc" -ne 0 && "$hs_a_after_mis" -eq 0 && "$pq02_fresh_rc" -ne 0 && "$hs_a_fresh" -eq 0 ]]; then
  record_case "PQ0-2" "PASS" "{\"old_session_rx_during_mismatch\":${pq02_old_rx},\"fresh_mismatch_hs_a\":${hs_a_fresh},\"reinit_mismatch_hs_a\":${hs_a_after_mis}}"
else
  record_case "PQ0-2" "FAIL" "{\"old_session_rx_during_mismatch\":${pq02_old_rx},\"mis_rc\":${pq02_mis_ping_rc},\"hs_a_after_mis\":${hs_a_after_mis},\"fresh_rc\":${pq02_fresh_rc},\"hs_a_fresh\":${hs_a_fresh}}"
fi

# PQ0-3 outcome: does responder tv_sec advance under PSK mismatch?
if [[ "$hs_b_fresh" -gt 0 || "$hs_b_after_reinit" -gt "$hs_b_before_reinit" ]]; then
  pq03_adv=true
  pq03_detector="probe_link_down_135s"
else
  pq03_adv=false
  pq03_detector="tv_sec_frozen_135s"
fi
record_case "PQ0-3" "PASS" "{\"responder_fresh_tv_sec\":${hs_b_fresh},\"responder_before_reinit\":${hs_b_before_reinit},\"responder_after_reinit\":${hs_b_after_reinit},\"responder_advances_under_mismatch\":${pq03_adv},\"selected_max_stall_detector\":\"${pq03_detector}\"}"

# ===========================================================================
# PQ0-5: Interface re-creation (reboot model) yields all-zero PSK
# ===========================================================================
ip -n "$NS_A" link del wg0
ip -n "$NS_A" link add wg0 type wireguard
ip netns exec "$NS_A" wg set wg0 listen-port 51991 private-key "${WORK_DIR}/a.key" \
  peer "$PUB_B" endpoint 198.51.100.2:51992 allowed-ips 10.219.0.0/30
ip -n "$NS_A" link set wg0 up

pq05_nl="$(nl_verify_psk "$NS_A" wg0 ZERO || true)"
pq05_cli="$(ip netns exec "$NS_A" wg show wg0 preshared-keys | awk '{print $2; exit}')"
if [[ "$pq05_nl" == "MATCH" && "$pq05_cli" == "(none)" ]]; then
  record_case "PQ0-5" "PASS" "{\"netlink_all_zero\":true,\"wg_cli_none\":true}"
else
  record_case "PQ0-5" "FAIL" "{\"netlink_all_zero\":false,\"nl\":\"${pq05_nl}\",\"wg_cli\":\"${pq05_cli}\"}"
fi

# Clean up ephemeral namespaces BEFORE taking post-run root netns snapshot.
ip netns del "$NS_A" 2>/dev/null || true
ip netns del "$NS_B" 2>/dev/null || true

snapshot_root_netns "${WORK_DIR}/root-after.txt"
ROOT_CLEAN=true
if ! diff -u "${WORK_DIR}/root-before.txt" "${WORK_DIR}/root-after.txt" > "${WORK_DIR}/root-diff.txt"; then
  ROOT_CLEAN=false
  echo "FAIL: root netns mutated!" >&2
  cat "${WORK_DIR}/root-diff.txt" >&2
fi

python3 - "$RESULTS_JSONL" "$OUT_DIR" "$HOST_TAG" "$KREL" "$(uname -m)" "$ROOT_CLEAN" <<'PY'
import json, pathlib, sys
jsonl_path, out_dir, host_tag, krel, arch, root_clean = sys.argv[1:7]
root_ok = (root_clean == "true")
cases = [json.loads(line) for line in pathlib.Path(jsonl_path).read_text().splitlines() if line.strip()]
all_pass = root_ok and all(c["status"] == "PASS" for c in cases)
summary = {
    "schema_version": 1,
    "release": "v0.7.0",
    "suite": "stage0-pq",
    "host_tag": host_tag,
    "kernel_release": krel,
    "arch": arch,
    "root_netns_byte_identical": root_ok,
    "all_pass": all_pass,
    "passed": sum(1 for c in cases if c["status"] == "PASS"),
    "total": len(cases),
    "cases": cases,
}
out = pathlib.Path(out_dir)
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

lines = [
    f"# PQ Stage 0 Results (`{host_tag}`)",
    "",
    f"- Kernel: `{krel}` (`{arch}`)",
    f"- Root netns byte-identical before/after: `{root_ok}`",
    f"- Result: `{summary['passed']}/{summary['total']}` PASS",
    "",
    "| Case | Status | Measured Metrics |",
    "| :--- | :--- | :--- |",
]
for c in cases:
    m = json.dumps(c["metrics"], sort_keys=True)
    lines.append(f"| `{c['id']}` | **{c['status']}** | `{m}` |")
(out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"STAGE0_PQ_SUMMARY host={host_tag} kernel={krel} root_clean={root_ok} pass={summary['passed']}/{summary['total']}")
if not all_pass:
    sys.exit(1)
PY
