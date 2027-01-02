# SPDX-License-Identifier: MIT OR Apache-2.0
"""UDP load for the v0.9.0 measurements. `sink PORT`, or
`send DST PORT PAYLOAD PPS SECONDS [ON_S OFF_S]` (PPS applies while on)."""
import socket, sys, time

if sys.argv[1] == "sink":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind(("0.0.0.0", int(sys.argv[2])))
    while True:
        s.recv(65536)

dst, port, size, pps, seconds = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), \
    float(sys.argv[5]), float(sys.argv[6])
on, off = (float(sys.argv[7]), float(sys.argv[8])) if len(sys.argv) > 7 else (1.0, 0.0)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((dst, port))
data = bytes(size)
start = time.monotonic()
sent = 0
while (now := time.monotonic() - start) < seconds:
    period = on + off
    into = now % period
    # Packets owed by now, counting only the on parts.
    due = int((int(now // period) * on + min(into, on)) * pps)
    while sent < due:
        try:
            s.send(data)
        except OSError:
            pass
        sent += 1
    time.sleep(min(0.002, 1 / pps) if into < on else min(0.002, period - into))
