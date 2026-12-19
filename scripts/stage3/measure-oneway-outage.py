#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""True one-way UDP sequence outage probe (replaces iputils ping MININTERVAL=10ms bug — Mythos C1).

Receiver stamps `time.monotonic()` on every arriving packet and reports exact
`max_gap_ms` (measured purely on the receiver clock, zero cross-host skew!).
"""

import argparse
import json
import socket
import struct
import time

MAGIC = b"TEOW"
FMT = "!4sQd"


def run_recv(bind_ip: str, bind_port: int, idle_timeout_s: float) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, bind_port))
    sock.settimeout(idle_timeout_s)

    first_seq = None
    last_seq = None
    prev_t = None
    prev_seq = None
    recv_cnt = 0
    max_gap_ms = 0.0
    max_gap_pkts = 0
    gaps = []

    while True:
        try:
            data, _ = sock.recvfrom(256)
        except socket.timeout:
            break
        if len(data) < struct.calcsize(FMT):
            continue
        magic, seq, _tx = struct.unpack(FMT, data[: struct.calcsize(FMT)])
        if magic != MAGIC:
            continue
        now = time.monotonic()
        if first_seq is None:
            first_seq = seq
        last_seq = seq
        recv_cnt += 1
        if prev_t is not None and prev_seq is not None:
            dt_ms = (now - prev_t) * 1000.0
            missing = max(0, seq - prev_seq - 1)
            if missing > 0:
                if dt_ms > max_gap_ms:
                    max_gap_ms = dt_ms
                if missing > max_gap_pkts:
                    max_gap_pkts = missing
                if missing >= 5:
                    gaps.append({"from_seq": prev_seq, "to_seq": seq, "missing": missing, "gap_ms": round(dt_ms, 2)})
        prev_t = now
        prev_seq = seq

    span = (last_seq - first_seq + 1) if (first_seq is not None and last_seq is not None) else 0
    print(
        json.dumps(
            {
                "recv": recv_cnt,
                "seq_span": span,
                "lost": max(0, span - recv_cnt),
                "max_gap_pkts": max_gap_pkts,
                "max_gap_ms": round(max_gap_ms, 2),
                "major_gaps": gaps[:10],
            }
        )
    )


def run_send(dst_ip: str, dst_port: int, src_ip: str, mark: int, interval_ms: float, duration_s: float) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if mark > 0:
        sock.setsockopt(socket.SOL_SOCKET, 36, mark)  # SO_MARK
    if src_ip:
        sock.bind((src_ip, 0))
    interval_s = interval_ms / 1000.0
    t_end = time.monotonic() + duration_s
    t_next = time.monotonic()
    seq = 0
    while True:
        now = time.monotonic()
        if now >= t_end:
            break
        seq += 1
        try:
            sock.sendto(struct.pack(FMT, MAGIC, seq, now), (dst_ip, dst_port))
        except OSError:
            pass
        t_next += interval_s
        sleep_s = t_next - time.monotonic()
        if sleep_s > 0:
            time.sleep(sleep_s)
    print(json.dumps({"sent": seq, "interval_ms": interval_ms, "duration_s": duration_s}))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["send", "recv"], required=True)
    ap.add_argument("--bind", default="0.0.0.0:52040")
    ap.add_argument("--dst", default="10.99.4.30:52040")
    ap.add_argument("--src", default="")
    ap.add_argument("--mark", type=int, default=0)
    ap.add_argument("--interval-ms", type=float, default=2.0)
    ap.add_argument("--duration-s", type=float, default=3.0)
    ap.add_argument("--idle-timeout-s", type=float, default=1.0)
    args = ap.parse_args()
    if args.mode == "recv":
        ip, port = args.bind.rsplit(":", 1)
        run_recv(ip, int(port), args.idle_timeout_s)
    else:
        ip, port = args.dst.rsplit(":", 1)
        run_send(ip, int(port), args.src, args.mark, args.interval_ms, args.duration_s)


if __name__ == "__main__":
    main()
