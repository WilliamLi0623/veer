#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Stage 0 kernel probe for the S-BFD forward-path echo (design draft 2, section 9, checks R1..R7).
#
# With the echo, a headend writes a whole SRv6 packet itself, on an IPPROTO_RAW socket: an IPv6 header
# whose destination is a uSID carrier that goes to the peer and back, around an inner IPv4 UDP datagram
# from the peer's probe address to its own. Only the peer's kernel handles it, and nothing is installed
# on any node for it. This script checks the kernel behaviour that design relies on. It uses NO veer
# binary: iproute2 (ip, tc, ss, nstat), sysctl, python3 sockets, awk, and when present wg (R6), capsh
# or setpriv (R7) and tcpdump (failure diagnostics).
#
# Topology: ephemeral namespaces srv6-lab-e0-{a,b,c}, full veth mesh, 5 ms netem on every link end.
#   A = headend (node 1), B = endpoint (node 2), C = relay (node 3).
# The data plane is the one veerd installs (reference: scripts/test-sbfd-bidir-cut-netns.sh): VRF
# vrf-c10 (table 1030), dummy sr0 carrying <block>:<id>::1/128, "sr tunsrc", uN "End flavors next-csid
# lblen 32 nflen 16" on each /48, "End.DT4 vrftable" on the service SID /64, "to <block>::/32 lookup
# main", and the blackhole guard for the block that veerd adds in apply mode.
#
# Usage: sudo [REQUIRE_WG=1] bash scripts/lab/stage0-sbfd-echo.sh
#   REQUIRE_WG=1  R6 fails, instead of being skipped, without WireGuard or the wg tool (CI sets it).
# Every check prints one "PASS|FAIL|INFO [Rn] ..." verdict line (R4 prints the two captured headers as
# extra INFO lines first). A FAIL always means an assumption the design depends on does not hold.
# Exit status 0 and "STAGE0_SBFD_ECHO = PASS" when nothing failed.
set -Eeuo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi
for tool in ip tc ss nstat sysctl python3 awk timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: missing required command '$tool'" >&2
    exit 1
  fi
done

REQUIRE_WG="${REQUIRE_WG:-0}"
DELAY_MS=5
NS_A="srv6-lab-e0-a"
NS_B="srv6-lab-e0-b"
NS_C="srv6-lab-e0-c"
NSS=("$NS_A" "$NS_B" "$NS_C")
VRF="vrf-c10"
VRF_TABLE=1030
BLOCK="fd7e:7e00"
SERVICE="d010"
SRC_A="$BLOCK:1::1" # A's SRv6 source address: tunsrc and the outer source of the hand-built echo
PROBE_A="10.99.1.1"
PROBE_B="10.99.2.1"
REFL_PORT=52020
INNER_SRC="$PROBE_B" # inner source of the echo; R5 changes it

TMP_DIR="$(mktemp -d /tmp/veer-stage0-echo.XXXXXX)"
HELPER="${TMP_DIR}/echo_probe.py"
export NSTAT_HISTORY="${TMP_DIR}/nstat.history"
BG_PIDS=()
SUMMARY_DONE=0
STREAM_PID=""
REFL_PID=""

cleanup_netns() {
  local p ns
  for p in "${BG_PIDS[@]:-}"; do
    if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; fi
  done
  BG_PIDS=()
  for ns in "${NSS[@]}"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
}

on_exit() {
  local rc=$?
  trap - ERR
  cleanup_netns
  rm -rf "$TMP_DIR"
  if [[ "$SUMMARY_DONE" != 1 ]]; then
    echo "STAGE0_SBFD_ECHO = FAIL (aborted before the summary, exit ${rc})"
    exit 1
  fi
}
trap on_exit EXIT
trap 'echo "ERROR: line ${LINENO}: ${BASH_COMMAND}" >&2' ERR

# ---------------------------------------------------------------------------------------------------
# Socket helper.
#   echo     hand-built echoes on an IPPROTO_RAW socket, one or more loops ("name=carrier") per tick
#   udp      ordinary round trips to the reflector from a VRF socket
#   reflect  the reflector (the baseline)
#   capture  one kernel-encapsulated probe and one hand-built echo, read back with AF_PACKET
#   rawsock  whether the raw socket can be opened
# "echo" and "udp" print one line per loop:
#   name sent received rtt_p50_ms rtt_p99_ms rtt_max_ms send_errors errnos
cat >"$HELPER" <<'PY'
import argparse
import errno
import os
import select
import socket
import struct
import sys
import time

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def ename(e):
    return errno.errorcode.get(e.errno, str(e.errno))


def vrf_udp(vrf, ip, port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, vrf.encode())
    s.bind((ip, port))
    return s


def raw_socket():
    return socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def echo_packet(outer_src, carrier, inner_src, inner_dst, sport, dport, payload, ident):
    """The whole packet: IPv6 (next header 4, flow label 0, hop limit 64), IPv4, UDP, payload."""
    src4, dst4 = socket.inet_aton(inner_src), socket.inet_aton(inner_dst)
    ulen = 8 + len(payload)
    pseudo = src4 + dst4 + struct.pack("!BBH", 0, 17, ulen)
    csum = checksum(pseudo + struct.pack("!HHHH", sport, dport, ulen, 0) + payload) or 0xFFFF
    udp = struct.pack("!HHHH", sport, dport, ulen, csum) + payload
    ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + ulen, ident & 0xFFFF, 0x4000, 64, 17, 0, src4, dst4)
    ip4 = ip4[:10] + struct.pack("!H", checksum(ip4)) + ip4[12:]
    inner = ip4 + udp
    outer = struct.pack("!IHBB16s16s", 0x60000000, len(inner), 4, 64,
                        socket.inet_pton(socket.AF_INET6, outer_src),
                        socket.inet_pton(socket.AF_INET6, carrier))
    return outer + inner


def payload48(nonce, stream, seq):
    return nonce + struct.pack("!B3xIQ", stream, seq, time.monotonic_ns()) + bytes(24)


def measure(a, names, send, rx, peer):
    """Each tick sends one datagram per loop; replies are matched by loop and sequence number."""
    nonce = os.urandom(8)  # ignores stragglers of an earlier run
    sent = [[] for _ in names]  # (wall time, errno or "-")
    rtt = [{} for _ in names]
    rx.setblocking(False)

    def drain(until):
        while True:
            left = until - time.monotonic()
            if not select.select([rx], [], [], max(left, 0))[0]:
                if left <= 0:
                    return
                continue
            try:
                data, src = rx.recvfrom(2048)
            except BlockingIOError:
                continue
            now = time.monotonic_ns()
            if len(data) == 48 and data[:8] == nonce and src == peer:
                stream, seq, ts = struct.unpack_from("!B3xIQ", data, 8)
                if stream < len(names) and seq < len(sent[stream]):
                    rtt[stream].setdefault(seq, (now - ts) / 1e6)

    step = a.interval_ms / 1000.0
    start = time.monotonic()
    ticks = 0
    while ticks < a.count:
        if a.stop_file and os.path.exists(a.stop_file):
            break
        for i in range(len(names)):
            err = "-"
            wall = time.time()
            try:
                send(i, ticks, payload48(nonce, i, ticks))
            except OSError as e:
                err = ename(e)
            sent[i].append((wall, err))
        if ticks == 0 and a.started_file:
            open(a.started_file, "w").close()
        ticks += 1
        drain(start + ticks * step)
    drain(time.monotonic() + a.linger_ms / 1000.0)

    if a.log:
        with open(a.log, "w") as f:
            for i, name in enumerate(names):
                for seq, (wall, err) in enumerate(sent[i]):
                    got = "%.3f" % rtt[i][seq] if seq in rtt[i] else "-"
                    f.write("%s %d %.6f %s %s\n" % (name, seq, wall, got, err))
    for i, name in enumerate(names):
        vals = sorted(rtt[i].values())
        errs = {}
        for _, err in sent[i]:
            if err != "-":
                errs[err] = errs.get(err, 0) + 1

        def pct(q):
            return "%.2f" % vals[round(q * (len(vals) - 1))] if vals else "-"

        print(name, len(sent[i]), len(vals), pct(0.5), pct(0.99), pct(1.0), sum(errs.values()),
              ",".join("%s:%d" % kv for kv in sorted(errs.items())) or "none")


def cmd_echo(a):
    loops = [spec.split("=", 1) for spec in a.loop]
    rx = vrf_udp(a.vrf, a.inner_dst)
    dport = rx.getsockname()[1]
    tx = raw_socket()  # one socket for every loop, not bound to the VRF, as in the design

    def send(i, seq, payload):
        carrier = loops[i][1]
        tx.sendto(echo_packet(a.outer_src, carrier, a.inner_src, a.inner_dst, a.sport, dport,
                              payload, seq), (carrier, 0))

    measure(a, [name for name, _ in loops], send, rx, (a.inner_src, a.sport))


def cmd_udp(a):
    s = vrf_udp(a.vrf, a.bind)
    dst = (a.dst, a.port)
    measure(a, ["refl"], lambda i, seq, payload: s.sendto(payload, dst), s, dst)


def cmd_reflect(a):
    s = vrf_udp(a.vrf, a.bind, a.port)
    open(a.ready_file, "w").close()
    while True:
        data, peer = s.recvfrom(2048)
        try:
            s.sendto(data, peer)
        except OSError as e:
            print("reply failed:", e, file=sys.stderr, flush=True)


def cmd_capture(a):
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
    cap.bind((a.iface, 0x0003))  # ETH_P_ALL: a protocol-specific socket does not see outgoing packets
    rx = vrf_udp(a.vrf, a.inner_dst)
    marks = {"kernel": b"KRNL" + os.urandom(12), "echo": b"ECHO" + os.urandom(12)}
    k = vrf_udp(a.vrf, a.inner_dst)
    k.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0xC0)
    k.sendto(marks["kernel"] + bytes(32), (a.inner_src, a.sport))
    pkt = echo_packet(a.outer_src, a.carrier, a.inner_src, a.inner_dst, a.sport,
                      rx.getsockname()[1], marks["echo"] + bytes(32), 1)
    raw_socket().sendto(pkt, (a.carrier, 0))
    found = {}
    deadline = time.monotonic() + 3
    while len(found) < 2:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([cap], [], [], left)[0]:
            break
        data, src = cap.recvfrom(4096)
        if src[1] != 0x86DD or src[2] != 4 or len(data) < 40:  # IPv6, PACKET_OUTGOING
            continue
        for name, mark in marks.items():
            if mark in data:
                word, plen, nh, hlim = struct.unpack_from("!IHBB", data, 0)
                # Outer next header 4 is IPv4 directly; anything else is printed as it is.
                tos = "0x%02x" % data[41] if nh == 4 else "-"
                found[name] = (
                    "src=%s dst=%s tc=0x%02x flowlabel=0x%05x hlim=%d nh=%d plen=%d inner_tos=%s "
                    % (socket.inet_ntop(socket.AF_INET6, data[8:24]),
                       socket.inet_ntop(socket.AF_INET6, data[24:40]),
                       (word >> 20) & 0xFF, word & 0xFFFFF, hlim, nh, plen, tos))
    for name in ("kernel", "echo"):
        print(name, found.get(name, "not_captured"))


def cmd_rawsock(a):
    has = "unknown"
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("CapEff:"):
                has = (int(line.split()[1], 16) >> 13) & 1
    try:
        raw_socket().close()
        result = "opened"
    except OSError as e:
        result = ename(e)
    print(has, result)


p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)
stream = argparse.ArgumentParser(add_help=False)
stream.add_argument("--vrf", required=True)
stream.add_argument("--count", type=int, default=50)
stream.add_argument("--interval-ms", type=float, default=10)
stream.add_argument("--linger-ms", type=float, default=300)
stream.add_argument("--stop-file")
stream.add_argument("--started-file")
stream.add_argument("--log")
addrs = argparse.ArgumentParser(add_help=False)
addrs.add_argument("--outer-src", required=True)
addrs.add_argument("--inner-src", required=True)
addrs.add_argument("--inner-dst", required=True)
addrs.add_argument("--sport", type=int, required=True)

e = sub.add_parser("echo", parents=[stream, addrs])
e.add_argument("--loop", action="append", required=True, help="name=carrier")
e.set_defaults(func=cmd_echo)
u = sub.add_parser("udp", parents=[stream])
u.add_argument("--bind", required=True)
u.add_argument("--dst", required=True)
u.add_argument("--port", type=int, required=True)
u.set_defaults(func=cmd_udp)
r = sub.add_parser("reflect")
r.add_argument("--vrf", required=True)
r.add_argument("--bind", required=True)
r.add_argument("--port", type=int, required=True)
r.add_argument("--ready-file", required=True)
r.set_defaults(func=cmd_reflect)
c = sub.add_parser("capture", parents=[addrs])
c.add_argument("--vrf", required=True)
c.add_argument("--iface", required=True)
c.add_argument("--carrier", required=True)
c.set_defaults(func=cmd_capture)
sub.add_parser("rawsock").set_defaults(func=cmd_rawsock)
args = p.parse_args()
args.func(args)
PY

# ---------------------------------------------------------------------------------------------------
# Helpers

# uSID carrier for the given node ids, ending in the service function: carrier 2 1 -> B, A, End.DT4.
carrier() {
  local out="$BLOCK" n tail="::"
  for n in "$@"; do out+=":${n}"; done
  # Five node ids and the function fill all 128 bits: no zero tail to write.
  if (($# >= 5)); then tail=""; fi
  printf '%s:%s%s\n' "$out" "$SERVICE" "$tail"
}

# A /24 steered into a uSID carrier, as veerd installs a policy route.
route4() { # <ns> <prefix> <table> <carrier>
  ip -n "$1" route replace "$2" table "$3" proto 199 encap seg6 mode encap.red segs "$4" dev sr0
}

ctr() { # <ns> <nstat counter name>
  ip netns exec "$1" nstat -asz "$2" | awk -v n="$2" '$1 == n { v = $2 } END { print v + 0 }'
}

# Every helper run on A is bounded.
in_a() { timeout -k 2 60 ip netns exec "$NS_A" python3 -I "$HELPER" "$@"; }

declare -A E_SENT=() E_RECV=() E_P50=() E_P99=() E_MAX=() E_NERR=() E_ERRS=()

stats_reset() { # <loop name...>
  local n
  for n in "$@"; do
    E_SENT[$n]=0 E_RECV[$n]=0 E_P50[$n]=- E_P99[$n]=- E_MAX[$n]=- E_NERR[$n]=1 E_ERRS[$n]=setup_failed
  done
}

stats_load() { # <output file>
  local n s r p50 p99 max nerr errs
  while read -r n s r p50 p99 max nerr errs; do
    E_SENT[$n]=$s E_RECV[$n]=$r E_P50[$n]=$p50 E_P99[$n]=$p99 E_MAX[$n]=$max E_NERR[$n]=$nerr E_ERRS[$n]=$errs
  done <"$1"
}

echo_args() { # sets ECHO_ARGS
  ECHO_ARGS=(echo --vrf "$VRF" --outer-src "$SRC_A" --inner-src "$INNER_SRC" --inner-dst "$PROBE_A"
    --sport "$REFL_PORT")
}

# Hand-built echoes from A: echo_run <count> <interval ms> <name=carrier>...
echo_run() {
  local count="$1" interval="$2" spec
  shift 2
  local args=()
  for spec in "$@"; do
    args+=(--loop "$spec")
    stats_reset "${spec%%=*}"
  done
  echo_args
  if in_a "${ECHO_ARGS[@]}" --count "$count" --interval-ms "$interval" "${args[@]}" \
    >"$TMP_DIR/run.out" 2>"$TMP_DIR/run.err"; then
    stats_load "$TMP_DIR/run.out"
  else
    echo "  echo sender could not run: $(tail -n 1 "$TMP_DIR/run.err")" >&2
  fi
}

# Round trips from A to the reflector on B: refl_run <count> <interval ms>; stats under "refl".
refl_run() {
  stats_reset refl
  if in_a udp --vrf "$VRF" --bind "$PROBE_A" --dst "$PROBE_B" --port "$REFL_PORT" \
    --count "$1" --interval-ms "$2" >"$TMP_DIR/refl.out" 2>"$TMP_DIR/refl.err"; then
    stats_load "$TMP_DIR/refl.out"
  else
    echo "  reflector probe could not run: $(tail -n 1 "$TMP_DIR/refl.err")" >&2
  fi
}

# Sends one echo (or reflector probe) at a time until one returns (neighbour discovery, WG handshake).
wait_path() { # <carrier>, or "refl"
  local _
  for _ in $(seq 1 10); do
    if [[ "$1" == refl ]]; then
      refl_run 1 10
      if ((E_RECV[refl] > 0)); then return 0; fi
    else
      echo_run 1 10 "warm=$1"
      if ((E_RECV[warm] > 0)); then return 0; fi
    fi
  done
  return 1
}

warm_up() {
  local c
  for c in refl "$C_HAIR" "$C_VIA" "$C_TWO" "$C_MAX"; do
    wait_path "$c" || echo "  warm-up: nothing returned for ${c}"
  done
}

enough() { # <received> <sent>: something was sent and at least 98% of it came back
  (($2 > 0 && $1 * 100 >= $2 * 98))
}

num_ge() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a != "-" && a + 0 >= b + 0) }'; }

loss_pct() { awk -v s="$1" -v r="$2" 'BEGIN { printf "%.2f", s ? (s - r) * 100 / s : 100 }'; }

# The three loop shapes of section 9 and one at the length limit of section 5.1, each on its own: sets LOOPS_TEXT and LOOPS_RC (0 = all hold).
# Columns: name, carrier, packets B and C forward per echo, link crossings (5 ms each).
run_loops() {
  local name c bf cf hops label b0 c0 fb fc
  LOOPS_TEXT=""
  LOOPS_RC=0
  while IFS='|' read -r name c bf cf hops label; do
    b0="$(ctr "$NS_B" Ip6OutForwDatagrams)"
    c0="$(ctr "$NS_C" Ip6OutForwDatagrams)"
    echo_run 50 10 "$name=$c"
    fb=$(($(ctr "$NS_B" Ip6OutForwDatagrams) - b0))
    fc=$(($(ctr "$NS_C" Ip6OutForwDatagrams) - c0))
    LOOPS_TEXT+=" [${label}] ${E_RECV[$name]}/${E_SENT[$name]}, errors ${E_ERRS[$name]}, B fwd ${fb}, C fwd ${fc}, p50 ${E_P50[$name]} ms;"
    enough "${E_RECV[$name]}" "${E_SENT[$name]}" &&
      ((E_SENT[$name] == 50 && E_NERR[$name] == 0 && fb >= bf * E_RECV[$name] && fc >= cf * E_RECV[$name])) &&
      num_ge "${E_P50[$name]}" $((hops * DELAY_MS - 1)) || LOOPS_RC=1
  done <<EOF
hair|$C_HAIR|1|0|2|B,A,func
via|$C_VIA|1|1|3|B,C,A,func
two|$C_TWO|1|2|4|C,B,C,A,func
max|$C_MAX|2|2|5|C,B,C,B,A,func
EOF
}

now() { date +%s.%N; }

# A 50/s two-loop stream (echo0 = B,C,A; echo1 = C,B,C,A), one socket, until stream_stop.
stream_start() { # <tag>
  local tag="$1" _
  rm -f "$TMP_DIR/$tag".*
  echo_args
  in_a "${ECHO_ARGS[@]}" --loop "echo0=$C_VIA" --loop "echo1=$C_TWO" --count 1500 --interval-ms 20 \
    --stop-file "$TMP_DIR/$tag.stop" --started-file "$TMP_DIR/$tag.started" \
    --log "$TMP_DIR/$tag.log" >"$TMP_DIR/$tag.out" 2>"$TMP_DIR/$tag.err" &
  STREAM_PID=$!
  BG_PIDS+=("$STREAM_PID")
  for _ in $(seq 1 100); do
    if [[ -e "$TMP_DIR/$tag.started" ]]; then return 0; fi
    sleep 0.05
  done
  echo "  stream $tag did not start: $(tail -n 1 "$TMP_DIR/$tag.err")" >&2
}

stream_stop() { # <tag>
  touch "$TMP_DIR/$1.stop"
  wait "$STREAM_PID" || true
  [[ -f "$TMP_DIR/$1.log" ]] || : >"$TMP_DIR/$1.log"
}

# "sent received errnos" for one loop's packets sent inside (from, to), in seconds.
window() { # <log> <loop> <from> <to>
  awk -v n="$2" -v a="$3" -v b="$4" '
    $1 == n && $3 + 0 > a + 0 && $3 + 0 < b + 0 { s++; if ($4 != "-") r++; if ($5 != "-") e[$5]++ }
    END { for (k in e) out = out (out == "" ? "" : ",") k ":" e[k]; print s + 0, r + 0, (out == "" ? "none" : out) }' "$1"
}

# Runs the two-loop stream across a fault: fault_run <tag> <inject fn> <restore fn>
#   <expected echo0 during the fault: stops|continues> <expected echo1>
# Sets PHASE_TEXT and PHASE_RC. The 100 ms margins keep packets in flight at an edge out of a window.
# Each window must hold at least 50 packets (the sleeps give about 65 to 70 at 50/s), so that the 98%
# rule tolerates one lost packet instead of requiring every one.
fault_run() {
  local tag="$1" inject="$2" restore="$3" t0 t1 t2 t3 loop want
  local pre_s pre_r cut_s cut_r cut_e post_s post_r
  stream_start "$tag"
  sleep 1.4
  t0="$(now)"
  "$inject"
  t1="$(now)"
  sleep 1.5
  t2="$(now)"
  "$restore"
  t3="$(now)"
  sleep 1.5
  stream_stop "$tag"
  PHASE_TEXT=""
  PHASE_RC=0
  for loop in echo0 echo1; do
    if [[ "$loop" == echo0 ]]; then want="$4"; else want="$5"; fi
    read -r pre_s pre_r _ <<<"$(window "$TMP_DIR/$tag.log" "$loop" 0 "$(awk -v t="$t0" 'BEGIN { printf "%.6f", t - 0.1 }')")"
    read -r cut_s cut_r cut_e <<<"$(window "$TMP_DIR/$tag.log" "$loop" "$t1" "$(awk -v t="$t2" 'BEGIN { printf "%.6f", t - 0.1 }')")"
    read -r post_s post_r _ <<<"$(window "$TMP_DIR/$tag.log" "$loop" "$(awk -v t="$t3" 'BEGIN { printf "%.6f", t + 0.1 }')" 9999999999)"
    PHASE_TEXT+=" ${loop} before ${pre_r}/${pre_s} during ${cut_r}/${cut_s} (send errors ${cut_e}) after ${post_r}/${post_s};"
    ((pre_s >= 50 && cut_s >= 50 && post_s >= 50)) && enough "$pre_r" "$pre_s" && enough "$post_r" "$post_s" || PHASE_RC=1
    if [[ "$want" == stops ]]; then
      ((cut_r == 0)) || PHASE_RC=1
    else
      enough "$cut_r" "$cut_s" || PHASE_RC=1
    fi
  done
}

netem() { # <ns> <dev> [loss]: the link end's qdisc, with or without total loss
  tc -n "$1" qdisc replace dev "$2" root netem delay "${DELAY_MS}ms" ${3:+loss "$3"}
}
cut_ab() { netem "$NS_A" vab 100%; }
heal_ab() { netem "$NS_A" vab; }
cut_ca() { netem "$NS_C" vca 100%; }
heal_ca() { netem "$NS_C" vca; }
# Delete before adding: "ip -6 route replace" does not swap a gateway route and a route without one, it
# can leave both.
del_route_b() { ip -n "$NS_A" -6 route del "$BLOCK:2::/48"; }
blackhole_route_b() {
  del_route_b
  ip -n "$NS_A" -6 route add blackhole "$BLOCK:2::/48" metric 1024 proto 4
}
heal_route_b() {
  del_route_b 2>/dev/null || true
  locator "$NS_A" 2 fd7e:98:12::2 vab
}
heal_route_b_wg() { # R6: the route to B is a device route on the tunnel
  del_route_b 2>/dev/null || true
  ip -n "$NS_A" -6 route add "$BLOCK:2::/48" dev wg-b metric 1024 proto 4
}

start_reflector() {
  local _
  rm -f "$TMP_DIR/refl.ready"
  timeout -k 2 200 ip netns exec "$NS_B" python3 -I "$HELPER" reflect --vrf "$VRF" --bind "$PROBE_B" \
    --port "$REFL_PORT" --ready-file "$TMP_DIR/refl.ready" >"$TMP_DIR/refl.log" 2>&1 &
  REFL_PID=$!
  BG_PIDS+=("$REFL_PID")
  for _ in $(seq 1 100); do
    if [[ -e "$TMP_DIR/refl.ready" ]]; then return 0; fi
    sleep 0.05
  done
  echo "  reflector did not start: $(tail -n 1 "$TMP_DIR/refl.log")" >&2
}

stop_reflector() {
  if [[ -n "$REFL_PID" ]]; then
    kill "$REFL_PID" 2>/dev/null || true
    wait "$REFL_PID" 2>/dev/null || true
    REFL_PID=""
  fi
}

begin_check() { # counter baseline for the diagnostics of the check that starts here
  local ns
  for ns in "${NSS[@]}"; do
    ip netns exec "$ns" nstat -asz >"$TMP_DIR/ctr.$ns" 2>/dev/null || true
  done
}

diag() { # <id>: called in a "||" context, so nothing in here aborts the run
  local ns
  echo "--- diagnostics for [$1] ---"
  echo "[a] ip rule; ip route show table $VRF_TABLE"
  ip -n "$NS_A" rule show
  ip -n "$NS_A" route show table "$VRF_TABLE"
  for ns in "${NSS[@]}"; do
    echo "[${ns##*-}] ip -6 route show"
    ip -n "$ns" -6 route show
    ip netns exec "$ns" nstat -asz >"$TMP_DIR/ctr.now" 2>/dev/null
    echo "[${ns##*-}] counter deltas since the check started"
    awk 'NR == FNR { old[$1] = $2; next }
      $1 ~ /^(Ip6InNoRoutes|IpInAddrErrors|IpExtInNoRoutes|IpInHdrErrors|UdpInErrors|UdpInCsumErrors|Ip6OutRequests|Ip6OutForwDatagrams)$/ {
        printf "    %s +%d\n", $1, $2 - old[$1] }' "$TMP_DIR/ctr.$ns" "$TMP_DIR/ctr.now"
  done
  if command -v tcpdump >/dev/null 2>&1; then
    ip netns exec "$NS_A" timeout 1 tcpdump -l -c 20 -ni any 2>&1 | cat >"$TMP_DIR/dump.a" &
    local pa=$!
    ip netns exec "$NS_B" timeout 1 tcpdump -l -c 20 -ni any 2>&1 | cat >"$TMP_DIR/dump.b" &
    local pb=$!
    sleep 0.3
    echo_run 10 20 "diag=$C_HAIR"
    wait "$pa"
    wait "$pb"
    echo "[a] tcpdump during 10 echoes B,A,func (${E_RECV[diag]}/${E_SENT[diag]} back, errors ${E_ERRS[diag]})"
    cat "$TMP_DIR/dump.a"
    echo "[b] tcpdump"
    cat "$TMP_DIR/dump.b"
  fi
  echo "--- end of diagnostics for [$1] ---"
}

declare -A STATUS=()
FAILS=0
report() { # <id> <PASS|FAIL|INFO> <text>
  STATUS[$1]="$2"
  printf '%s [%s] %s\n' "$2" "$1" "$3"
  if [[ "$2" == FAIL ]]; then
    FAILS=$((FAILS + 1))
    diag "$1" || true
  fi
}

verdict() { # <bash condition result: 0 = holds>
  if [[ "$1" == 0 ]]; then echo PASS; else echo FAIL; fi
}

snapshot_root() {
  {
    ip -4 route show table all 2>/dev/null | sort
    ip -6 route show table all 2>/dev/null | sed -E 's/ expires [0-9]+sec//g' | sort
    ip -4 rule show 2>/dev/null | sort
    ip -6 rule show 2>/dev/null | sort
    sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo "nf_hooks_lwtunnel absent"
  } >"$1"
}

# ---------------------------------------------------------------------------------------------------
# Topology

for m in vrf veth sch_netem wireguard; do
  modprobe "$m" 2>/dev/null || true
done
# Loaded on demand, the dummy module would add a dummy0 to the root namespace.
modprobe dummy numdummies=0 2>/dev/null || true
cleanup_netns
snapshot_root "$TMP_DIR/root-before.txt"

setup_node() { # <ns> <node id>
  local ns="$1" id="$2"
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -q -w \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.seg6_enabled=1 \
    net.ipv6.conf.default.seg6_enabled=1 \
    net.ipv6.conf.default.accept_dad=0 \
    net.ipv4.ip_forward=1 \
    net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0
  ip -n "$ns" link add sr0 type dummy
  ip -n "$ns" link set sr0 up
  ip -n "$ns" link add "$VRF" type vrf table "$VRF_TABLE"
  ip -n "$ns" link set "$VRF" up
  ip netns exec "$ns" sysctl -q -w net.vrf.strict_mode=1
  ip -n "$ns" route replace unreachable default metric 4278198272 table "$VRF_TABLE"
  ip -n "$ns" -6 route replace "$BLOCK:${id}::/48" encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
  ip -n "$ns" addr add "$BLOCK:${id}::1/128" dev sr0
  ip -n "$ns" sr tunsrc set "$BLOCK:${id}::1"
  ip -n "$ns" -6 route replace "$BLOCK:${id}:$SERVICE::/64" encap seg6local action End.DT4 vrftable "$VRF_TABLE" dev "$VRF"
  ip -n "$ns" -6 rule add pref 100 to "$BLOCK::/32" lookup main
  ip -n "$ns" -6 route add blackhole "$BLOCK::/32" metric 4096 proto 199
  ip -n "$ns" link add svc30 type dummy
  ip -n "$ns" link set svc30 master "$VRF" up
  ip -n "$ns" addr add "10.99.${id}.1/24" dev svc30
}

add_link() { # <ns x> <ns y> <if x> <if y> <subnet>; the veth pair never touches the root netns
  ip -n "$1" link add "$3" type veth peer name "$4" netns "$2"
  local ns dev host
  for host in 1 2; do
    if [[ "$host" == 1 ]]; then ns="$1" dev="$3"; else ns="$2" dev="$4"; fi
    ip -n "$ns" addr add "10.98.${5}.${host}/30" dev "$dev"
    ip -n "$ns" -6 addr add "fd7e:98:${5}::${host}/64" nodad dev "$dev"
    ip -n "$ns" link set "$dev" mtu 1500 up
    ip netns exec "$ns" sysctl -q -w "net.ipv6.conf.${dev}.seg6_enabled=1"
    netem "$ns" "$dev"
  done
}

locator() { # <ns> <node id> <via> <dev>
  ip -n "$1" -6 route replace "$BLOCK:${2}::/48" via "$3" dev "$4" metric 1024 proto 4
}

setup_node "$NS_A" 1
setup_node "$NS_B" 2
setup_node "$NS_C" 3
add_link "$NS_A" "$NS_B" vab vba 12
add_link "$NS_A" "$NS_C" vac vca 13
add_link "$NS_C" "$NS_B" vcb vbc 23
locator "$NS_A" 2 fd7e:98:12::2 vab
locator "$NS_A" 3 fd7e:98:13::2 vac
locator "$NS_B" 1 fd7e:98:12::1 vba
locator "$NS_B" 3 fd7e:98:23::1 vbc
locator "$NS_C" 1 fd7e:98:13::1 vca
locator "$NS_C" 2 fd7e:98:23::2 vcb

# Only the reflector baseline (and R4's kernel-encapsulated probe) use a route. The echo installs none.
route4 "$NS_A" 10.99.2.0/24 "$VRF_TABLE" "$(carrier 2)"
route4 "$NS_B" 10.99.1.0/24 "$VRF_TABLE" "$(carrier 1)"

C_HAIR="$(carrier 2 1)"    # B, A, func
C_VIA="$(carrier 2 3 1)"   # B, C, A, func: echo 0 of a session whose primary is the direct link
C_TWO="$(carrier 3 2 3 1)" # C, B, C, A, func: echo 1 of its backup A-C-B
C_MAX="$(carrier 3 2 3 2 1)" # C, B, C, B, A, func: five node slots, the longest one-container loop

echo "=== Stage 0: S-BFD forward-path echo, kernel $(uname -r), $(ip -V 2>&1) ==="
start_reflector
warm_up
declare -A REDIR0=()
for ns in "${NSS[@]}"; do REDIR0[$ns]="$(ctr "$ns" Icmp6OutRedirects)"; done

# ---------------------------------------------------------------------------------------------------
# R1: the hand-built packet leaves A, is forwarded by B (and C) and comes back into A's VRF socket.
begin_check
run_loops
report R1 "$(verdict $LOOPS_RC)" "hand-built echo on IPPROTO_RAW in A, delivered to a UDP socket on ${PROBE_A} in ${VRF}:${LOOPS_TEXT}"

# R2: nothing on B but the kernel: no process, no listening socket, and its VRF device down.
begin_check
stop_reflector
ip netns pids "$NS_B" | xargs -r kill 2>/dev/null || true
sleep 0.2
r2_pids="$(ip netns pids "$NS_B" | wc -l)"
r2_socks="$(ip netns exec "$NS_B" ss -H -lntuw | wc -l)"
ip -n "$NS_B" link set "$VRF" down
r2_link="$(ip -n "$NS_B" -o link show "$VRF" | awk '{ for (i = 1; i < NF; i++) if ($i == "state") print $(i + 1) }')"
run_loops
r2_rc=$LOOPS_RC
((r2_pids == 0 && r2_socks == 0)) && [[ "$r2_link" == DOWN ]] || r2_rc=1
report R2 "$(verdict $r2_rc)" "B has ${r2_pids} processes, ${r2_socks} listening sockets, ${VRF} state ${r2_link}:${LOOPS_TEXT}"
ip -n "$NS_B" link set "$VRF" up
ip -n "$NS_B" -6 route replace "$BLOCK:2:$SERVICE::/64" encap seg6local action End.DT4 vrftable "$VRF_TABLE" dev "$VRF"
start_reflector
# R4, R6 and R7 compare against this reflector: without it their figures mean nothing.
if ! wait_path refl; then
  echo "ERROR: after R2 put B's ${VRF} back up, the reflector on B does not answer: the test bed is broken" >&2
  diag R2-restore || true
  exit 1
fi

# R3: attribution. Slot 0 = direct A-B, slot 1 = A-C-B, both echoes at 50/s on one socket.
begin_check
r3_rc=0
fault_run r3a cut_ab heal_ab stops continues
r3_text="(a) 100% loss A->B on the direct link:${PHASE_TEXT}"
((PHASE_RC == 0)) || r3_rc=1
fault_run r3b cut_ca heal_ca stops stops
r3_text+=" (b) 100% loss C->A:${PHASE_TEXT}"
((PHASE_RC == 0)) || r3_rc=1
fault_run r3c del_route_b heal_route_b stops continues
r3_text+=" (c1) A's route to B's /48 deleted (the /32 blackhole guard remains):${PHASE_TEXT}"
((PHASE_RC == 0)) || r3_rc=1
fault_run r3d blackhole_route_b heal_route_b stops continues
r3_text+=" (c2) that route replaced with a blackhole:${PHASE_TEXT}"
((PHASE_RC == 0)) || r3_rc=1
report R3 "$(verdict $r3_rc)" "echo0 = B,C,A,func, echo1 = C,B,C,A,func: ${r3_text}"

# R4: the outer header of a kernel-encapsulated probe next to the hand-built echo, on A's egress.
begin_check
wait_path refl || true
r4_kernel="kernel not_captured"
r4_echo="echo not_captured"
if in_a capture --vrf "$VRF" --iface vab --carrier "$C_HAIR" --outer-src "$SRC_A" --inner-src "$PROBE_B" \
  --inner-dst "$PROBE_A" --sport "$REFL_PORT" >"$TMP_DIR/r4.out" 2>"$TMP_DIR/r4.err"; then
  { read -r r4_kernel && read -r r4_echo; } <"$TMP_DIR/r4.out" || true
else
  echo "  capture could not run: $(tail -n 1 "$TMP_DIR/r4.err")" >&2
fi
echo "INFO [R4] outer header, kernel encap.red (IP_TOS 0xc0): ${r4_kernel#kernel }"
echo "INFO [R4] outer header, hand-built echo:                ${r4_echo#echo }"
hdr_field() { # <captured line> <name>: the value, or nothing
  local re=" $2=([^ ]+) "
  if [[ " $1 " =~ $re ]]; then printf '%s' "${BASH_REMATCH[1]}"; fi
}
r4_rc=0
r4_text=""
for f in src flowlabel hlim nh; do
  r4_k="$(hdr_field "$r4_kernel" "$f")"
  r4_e="$(hdr_field "$r4_echo" "$f")"
  [[ -n "$r4_k" && "$r4_k" == "$r4_e" ]] || r4_rc=1
  r4_text+=" ${f} ${r4_k:-not_captured}/${r4_e:-not_captured}"
done
[[ "$(hdr_field "$r4_kernel" src)" == "$SRC_A" && "$(hdr_field "$r4_kernel" nh)" == 4 ]] || r4_rc=1
report R4 "$(verdict $r4_rc)" "outer header, kernel/echo, must be equal with source ${SRC_A} and next header 4:${r4_text} (traffic class is recorded above, not compared)"

# R5: the same echo with a local inner source. Informational: why the inner source is the peer's.
begin_check
INNER_SRC="$PROBE_A"
echo_run 20 10 "local=$C_HAIR"
r5_off="${E_RECV[local]}/${E_SENT[local]}"
ip netns exec "$NS_A" sysctl -q -w net.ipv4.conf.all.accept_local=1
echo_run 20 10 "local=$C_HAIR"
r5_on="${E_RECV[local]}/${E_SENT[local]}"
ip netns exec "$NS_A" sysctl -q -w net.ipv4.conf.all.accept_local=0
INNER_SRC="$PROBE_B"
report R5 INFO "echo with inner source = A's own ${PROBE_A}: ${r5_off} returned with accept_local=0, ${r5_on} with accept_local=1"

# R7: what else an operator would want to know. Informational.
begin_check
r7_cap="not tested (no usable capsh or setpriv)"
r7_raw=""
if command -v capsh >/dev/null 2>&1; then
  r7_raw="$(timeout 10 ip netns exec "$NS_A" capsh --drop=cap_net_raw -- -c 'exec python3 -I "$1" rawsock' x "$HELPER" 2>"$TMP_DIR/cap.err")" || r7_raw=""
fi
if [[ "$r7_raw" != "0 "* ]] && command -v setpriv >/dev/null 2>&1; then
  r7_raw="$(timeout 10 ip netns exec "$NS_A" setpriv --bounding-set=-net_raw --inh-caps=-net_raw python3 -I "$HELPER" rawsock 2>"$TMP_DIR/cap.err")" || r7_raw=""
fi
if [[ "$r7_raw" == "0 "* ]]; then
  r7_cap="socket() gives ${r7_raw#0 }"
elif [[ -n "$r7_raw" ]]; then
  r7_cap="not tested (CAP_NET_RAW could not be dropped)"
fi

stats_reset e1000
echo_args
in_a "${ECHO_ARGS[@]}" --loop "e1000=$C_HAIR" --count 1000 --interval-ms 20 \
  >"$TMP_DIR/r7.echo" 2>"$TMP_DIR/r7.echo.err" &
r7_pid=$!
BG_PIDS+=("$r7_pid")
refl_run 1000 20
wait "$r7_pid" || true
stats_load "$TMP_DIR/r7.echo"
r7_long="1000 each at 20 ms: echo loss $(loss_pct "${E_SENT[e1000]}" "${E_RECV[e1000]}")% of ${E_SENT[e1000]}, RTT p50/p99/max ${E_P50[e1000]}/${E_P99[e1000]}/${E_MAX[e1000]} ms; reflector loss $(loss_pct "${E_SENT[refl]}" "${E_RECV[refl]}")% of ${E_SENT[refl]}, RTT ${E_P50[refl]}/${E_P99[refl]}/${E_MAX[refl]} ms"

set_rpf() { # <value>: A's VRF and underlay devices (conf.all stays 0)
  ip netns exec "$NS_A" sysctl -q -w "net.ipv4.conf.vab.rp_filter=$1" \
    "net.ipv4.conf.vac.rp_filter=$1" "net.ipv4.conf.${VRF}.rp_filter=$1"
}
set_rpf 1
echo_run 20 10 "rpf=$C_HAIR"
refl_run 20 10
r7_rpf="echo ${E_RECV[rpf]}/${E_SENT[rpf]}, reflector ${E_RECV[refl]}/${E_SENT[refl]}"
set_rpf 0

r7_redir=""
for ns in "${NSS[@]}"; do
  r7_redir+=" ${ns##*-}=$(($(ctr "$ns" Icmp6OutRedirects) - ${REDIR0[$ns]}))"
done
# Those figures cannot move with this topology's routes. A redirect needs a link-local next hop (or an
# on-link destination), and B must also reach the packet's source, A's address, with no gateway at all
# (ndisc_send_redirect). Count once more with both: B's route to A via A's link-local address, and an
# on-link host route to A's source. The hairpinned destination is A's service SID, not that address.
r7_ll="$(ip -n "$NS_A" -6 -o addr show dev vab scope link | awk 'NR == 1 { sub("/.*", "", $4); print $4 }')"
r7_redir_ll="not tested (no link-local address on A's vab)"
if [[ -n "$r7_ll" ]]; then
  ip -n "$NS_B" -6 route del "$BLOCK:1::/48" # see del_route_b
  locator "$NS_B" 1 "$r7_ll" vba
  ip -n "$NS_B" -6 route add "$SRC_A/128" dev vba
  r7_b0="$(ctr "$NS_B" Icmp6OutRedirects)"
  echo_run 100 10 "redir=$C_HAIR"
  r7_redir_ll="B=$(($(ctr "$NS_B" Icmp6OutRedirects) - r7_b0)) with ${E_RECV[redir]}/${E_SENT[redir]} echoes back"
  ip -n "$NS_B" -6 route del "$SRC_A/128" dev vba
  ip -n "$NS_B" -6 route del "$BLOCK:1::/48"
  locator "$NS_B" 1 fd7e:98:12::1 vba
fi
report R7 INFO "without CAP_NET_RAW: ${r7_cap}. Icmp6OutRedirects since warm-up, B reaching A's source through a gateway (the kernel then sends no redirect, so these say nothing about the hairpin):${r7_redir}. Icmp6OutRedirects with B's route to A via A's link-local address AND an on-link route to A's source (without the second, none can be sent): ${r7_redir_ll}. ${r7_long}. rp_filter=1 on A's ${VRF}, vab, vac: ${r7_rpf}"

# ---------------------------------------------------------------------------------------------------
# R6: the standard underlay, one WireGuard device per peer. Every locator route moves onto it.
begin_check
r6_skip=""
if ! command -v wg >/dev/null 2>&1; then
  r6_skip="no wg tool"
elif ! ip -n "$NS_A" link add wg-try type wireguard 2>"$TMP_DIR/wg.err"; then
  r6_skip="cannot create a wireguard device: $(tail -n 1 "$TMP_DIR/wg.err")"
else
  ip -n "$NS_A" link del wg-try
fi
if [[ -n "$r6_skip" ]]; then
  if [[ "$REQUIRE_WG" == 1 ]]; then
    report R6 FAIL "WireGuard underlay not testable (${r6_skip}) and REQUIRE_WG=1"
  else
    report R6 INFO "SKIPPED, WireGuard underlay NOT verified (${r6_skip}; set REQUIRE_WG=1 to make this a failure)"
  fi
else
  # <node> <peer> <node id> <peer id> <peer's veth address>
  WG_LINKS=(
    "a b 1 2 10.98.12.2" "b a 2 1 10.98.12.1"
    "a c 1 3 10.98.13.2" "c a 3 1 10.98.13.1"
    "b c 2 3 10.98.23.1" "c b 3 2 10.98.23.2"
  )
  declare -A WG_KEY=() WG_PUB=()
  for l in "${WG_LINKS[@]}"; do
    read -r x y _ <<<"$l"
    WG_KEY[$x$y]="$(wg genkey)"
    WG_PUB[$x$y]="$(printf '%s\n' "${WG_KEY[$x$y]}" | wg pubkey)"
  done
  for l in "${WG_LINKS[@]}"; do
    read -r x y xid yid peer_addr <<<"$l"
    ns="srv6-lab-e0-$x"
    ip -n "$ns" link add "wg-$y" type wireguard
    ip netns exec "$ns" wg setconf "wg-$y" /dev/stdin <<EOF
[Interface]
PrivateKey = ${WG_KEY[$x$y]}
ListenPort = $((51800 + 10 * xid + yid))

[Peer]
PublicKey = ${WG_PUB[$y$x]}
AllowedIPs = ::/0
Endpoint = ${peer_addr}:$((51800 + 10 * yid + xid))
EOF
    ip -n "$ns" link set "wg-$y" mtu 1420 up
    ip netns exec "$ns" sysctl -q -w "net.ipv6.conf.wg-${y}.seg6_enabled=1"
    ip -n "$ns" -6 route del "$BLOCK:${yid}::/48" # see del_route_b
    ip -n "$ns" -6 route add "$BLOCK:${yid}::/48" dev "wg-$y" metric 1024 proto 4
  done
  wg_rx() { ip netns exec "$NS_A" wg show "$1" transfer | awk '{ print $2 + 0 }'; }

  warm_up
  rx_b="$(wg_rx wg-b)"
  rx_c="$(wg_rx wg-c)"
  run_loops
  r6_rc=$LOOPS_RC
  r6_loops="$LOOPS_TEXT"
  # The echoes really came back through the tunnels.
  (($(wg_rx wg-b) > rx_b && $(wg_rx wg-c) > rx_c)) || r6_rc=1
  fault_run r6a cut_ab heal_ab stops continues
  ((PHASE_RC == 0)) || r6_rc=1
  r6_cut="(a) 100% loss A->B on the direct underlay link:${PHASE_TEXT}"
  fault_run r6b cut_ca heal_ca stops stops
  ((PHASE_RC == 0)) || r6_rc=1
  r6_cut+=" (b) 100% loss C->A:${PHASE_TEXT}"
  fault_run r6c del_route_b heal_route_b_wg stops continues
  ((PHASE_RC == 0)) || r6_rc=1
  r6_cut+=" (c1) A's route to B's /48 deleted:${PHASE_TEXT}"
  fault_run r6d blackhole_route_b heal_route_b_wg stops continues
  ((PHASE_RC == 0)) || r6_rc=1
  r6_cut+=" (c2) that route replaced with a blackhole:${PHASE_TEXT}"

  # Informational: A accepts from each peer only that peer's /48, which excludes A's own source.
  # The last return hop is B for B,A,func and C,B,C,B,A,func, and C for the other two loops.
  ip netns exec "$NS_A" wg set wg-b peer "${WG_PUB[ba]}" allowed-ips "$BLOCK:2::/48"
  ip netns exec "$NS_A" wg set wg-c peer "${WG_PUB[ca]}" allowed-ips "$BLOCK:3::/48"
  r6_narrow=""
  for spec in "hair=$C_HAIR" "via=$C_VIA" "two=$C_TWO" "max=$C_MAX"; do
    echo_run 20 10 "$spec"
    r6_narrow+=" ${spec%%=*} ${E_RECV[${spec%%=*}]}/${E_SENT[${spec%%=*}]},"
  done
  refl_run 20 10
  r6_narrow+=" reflector ${E_RECV[refl]}/${E_SENT[refl]}"
  ip netns exec "$NS_A" wg set wg-b peer "${WG_PUB[ba]}" allowed-ips "::/0"
  ip netns exec "$NS_A" wg set wg-c peer "${WG_PUB[ca]}" allowed-ips "::/0"
  report R6 "$(verdict $r6_rc)" "WireGuard, one device per peer, AllowedIPs ::/0:${r6_loops} ${r6_cut} Informational, A's AllowedIPs narrowed to the peer's own /48 (excludes A's source):${r6_narrow}"
fi

# ---------------------------------------------------------------------------------------------------
# Summary
stop_reflector
cleanup_netns
snapshot_root "$TMP_DIR/root-after.txt"
if diff -u "$TMP_DIR/root-before.txt" "$TMP_DIR/root-after.txt"; then
  guard=PASS
else
  guard=FAIL
  FAILS=$((FAILS + 1))
fi
echo "$guard [GUARD] root namespace routes, rules and nf_hooks_lwtunnel unchanged"

echo
echo "=== Stage 0 summary (kernel $(uname -r)) ==="
printf '%-6s %-7s %-22s %s\n' CHECK RESULT "FAILURE BLOCKS DESIGN" WHAT
while IFS='|' read -r id blocks what; do
  printf '%-6s %-7s %-22s %s\n' "$id" "${STATUS[$id]:-MISSING}" "$blocks" "$what"
  if [[ -z "${STATUS[$id]:-}" ]]; then FAILS=$((FAILS + 1)); fi
done <<'EOF'
R1|yes|hand-built echo returns through B (and C) into the VRF
R2|yes|no process, socket or VRF needed on the peer
R3|yes|which fault stops which echo
R4|yes|outer source, flow label, hop limit, next header as the kernel writes them
R5|no (informational)|local inner source
R6|yes|WireGuard underlay, one device per peer
R7|no (informational)|capability, redirects, loss/RTT, rp_filter
EOF
printf '%-6s %-7s %-22s %s\n' GUARD "$guard" "lab hygiene" "root namespace untouched"
echo "elapsed: ${SECONDS}s"
SUMMARY_DONE=1
if ((FAILS > 0)); then
  echo "STAGE0_SBFD_ECHO = FAIL"
  exit 1
fi
echo "STAGE0_SBFD_ECHO = PASS"
