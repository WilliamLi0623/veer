#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Carry thresholds (`crates/veer-probe/src/cadence.rs`) against real WireGuard counters.

sudo python3 scripts/bench/measure-carry.py <case> --veerd BIN --veerctl BIN --out DIR
  framing          wg and veth counter deltas for known datagrams, no daemon
  control          Color 30 policies (S-BFD) on a diamond, or a full mesh with no policy
  light            control traffic plus one traffic class at a time
Writes DIR/<tag>.json with the per-second deltas of every wg interface.
"""
import argparse, json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wglab import Lab

SMALL, EXCESS, TOTAL = 256, 16 * 1024, 256 * 1024
HERE = os.path.dirname(os.path.abspath(__file__))
DIAMOND = [(1, 2), (1, 3), (3, 2), (1, 4), (4, 2)]


def judge(series):
    """The rule of CarryMap::observe over [(t, rx_bytes, rx_pkts, tx_bytes, tx_pkts)] deltas."""
    stats = {"seconds": 0.0, "bulk_windows": 0, "busy_windows": 0}
    peak = {"rx": [0, 0], "tx": [0, 0]}
    sums = {"rx": [0, 0], "tx": [0, 0]}
    last_bulk, busy_until = None, 0.0
    for t, dt, rb, rp, tb, tp in series:
        stats["seconds"] += dt
        bulk = False
        for name, b, p in (("rx", rb, rp), ("tx", tb, tp)):
            excess = max(0, b - p * SMALL) / dt
            peak[name] = [max(peak[name][0], excess), max(peak[name][1], b / dt)]
            sums[name] = [sums[name][0] + b, sums[name][1] + p]
            bulk |= excess >= EXCESS or b / dt >= TOTAL
        if bulk:
            stats["bulk_windows"] += 1
            if (last_bulk is not None and t - last_bulk <= 10) or t < busy_until:
                busy_until = t + 30
            last_bulk = t
        stats["busy_windows"] += t < busy_until
    for name in ("rx", "tx"):
        b, p = sums[name]
        stats[name] = {"bytes_s": round(b / stats["seconds"]), "pps": round(p / stats["seconds"], 1),
                       "bytes_pkt": round(b / max(p, 1)), "peak_excess_s": round(peak[name][0]),
                       "peak_bytes_s": round(peak[name][1])}
    return stats


def sample(lab, nodes, seconds, series, t0):
    prev = {n: lab.counters(n) for n in nodes}
    at = time.monotonic()
    for _ in range(int(seconds)):
        time.sleep(max(0, at + 1 - time.monotonic()))
        now = time.monotonic()
        for n in nodes:
            cur = lab.counters(n)
            for iface, values in cur.items():
                if iface.startswith("wg") and iface in prev[n]:
                    d = [a - b for a, b in zip(values, prev[n][iface])]
                    series.setdefault(f"n{n}:{iface}", []).append(
                        [round(now - t0, 3), now - at, *d])
            prev[n] = cur
        at = now


def framing(a):
    lab = Lab(a.tag, 2, [(1, 2)], a.work, a.veerd, a.veerctl)
    out, sink = {}, None
    try:
        lab.build()
        sink = subprocess.Popen(["ip", "netns", "exec", lab.ns(2), "python3",
                                 f"{HERE}/udpload.py", "sink", "7000"])
        time.sleep(0.5)
        load = ["ip", "netns", "exec", lab.ns(1), "python3", f"{HERE}/udpload.py", "send",
                "10.98.1.2", "7000"]
        subprocess.run(load + ["100", "100", "1"], check=True)  # handshake
        time.sleep(1)
        for size in (48, 160, 1000, 1372):
            before = lab.counters(1), lab.counters(2)
            subprocess.run(load + [str(size), "500", "2"], check=True)
            time.sleep(1)
            after = lab.counters(1), lab.counters(2)
            row = {}
            for label, node, iface, col in (("wg_tx", 0, "wg2", 2), ("wg_rx", 1, "wg1", 0),
                                            ("veth_tx", 0, "u2", 2), ("veth_rx", 1, "u1", 0)):
                bytes_ = after[node][iface][col] - before[node][iface][col]
                pkts = after[node][iface][col + 1] - before[node][iface][col + 1]
                row[label] = {"packets": pkts, "bytes_per_packet": round(bytes_ / max(pkts, 1), 1)}
            out[f"udp_payload_{size}"] = row
            print(size, json.dumps(row))
    finally:
        if sink:
            sink.kill()
            sink.wait()
        lab.close()
    return out


def control(a):
    links = DIAMOND if a.mesh == 0 else [(i, j) for i in range(1, a.mesh + 1)
                                          for j in range(i + 1, a.mesh + 1)]
    policies = None
    if a.policies:
        policies = {1: [(2, a.policies)], 2: [(1, a.policies)]}
        for extra in a.also:
            policies[extra] = [(2, a.policies)]
            policies[2].append((extra, a.policies))
    lab = Lab(a.tag, 4 if a.mesh == 0 else a.mesh, links, a.work, a.veerd, a.veerctl,
              policies=policies)
    series, out = {}, {}
    try:
        lab.build()
        for n in lab.nodes:
            lab.start(n)
        t0 = time.monotonic()
        sample(lab, [1], a.warm, series, t0)
        lab.check_alive()
        m = lab.metrics(1)
        if not m:
            raise RuntimeError("no metrics from node 1")
        out["wire_epoch_v3"] = m.get('te_wire_epoch{epoch="v3"}')
        out["sbfd_up"] = [sum(v for k, v in m.items() if k.startswith(f"te_sbfd_{s}_up"))
                          for s in ("primary", "backup")]
        steady_from = time.monotonic() - t0
        sample(lab, [1], a.seconds, series, t0)
        restart_at = time.monotonic() - t0
        if a.restart:
            lab.stop(2)
            sample(lab, [1], 8, series, t0)
            lab.start(2)
            sample(lab, [1], a.restart, series, t0)
        lab.check_alive()
        out["phases"] = {"steady_from": steady_from, "restart_at": restart_at}
        out["series"] = series
        out["summary"] = {}
        for key, rows in series.items():
            parts = {"start": [r for r in rows if r[0] <= steady_from],
                     "steady": [r for r in rows if steady_from < r[0] <= restart_at],
                     "restart": [r for r in rows if r[0] > restart_at]}
            out["summary"][key] = {k: judge(v) for k, v in parts.items() if v}
            out["summary"][key]["whole"] = judge(rows)
    finally:
        lab.close()
    return out


# name: (payload bytes, packets/s while on, directions)
CLASSES = {"ssh_trickle": (64, 10, 2), "voice_50pps_160B": (160, 50, 2),
           "1mbit_200B": (200, 625, 1), "1mbit_1200B": (1200, 104, 1),
           "2mbit_200B": (200, 1250, 1), "bulk_20mbit_1372B": (1372, 1822, 1)}


def light(a):
    lab = Lab(a.tag, 2, [(1, 2)], a.work, a.veerd, a.veerctl)
    out = {}
    procs = []
    try:
        lab.build()
        for n in lab.nodes:
            lab.start(n)
        lab.wait_v3()
        for node in (1, 2):
            procs.append(subprocess.Popen(["ip", "netns", "exec", lab.ns(node), "python3",
                                           f"{HERE}/udpload.py", "sink", "7000"]))
        time.sleep(35)
        for name, (size, pps, ways) in [("none", (0, 0, 0))] + list(CLASSES.items()):
            senders = [subprocess.Popen(
                ["ip", "netns", "exec", lab.ns(node), "python3", f"{HERE}/udpload.py", "send",
                 f"10.98.1.{3 - node}", "7000", str(size), str(pps), str(a.seconds + 3)])
                for node in (1, 2)[:ways]]
            time.sleep(1)
            series = {}
            sample(lab, [1], a.seconds, series, time.monotonic())
            for p in senders:
                p.wait()
            out[name] = {"series": series["n1:wg2"], "summary": judge(series["n1:wg2"])}
            print(name, json.dumps(out[name]["summary"]), flush=True)
            time.sleep(2)
    finally:
        for p in procs:
            p.kill()
        lab.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("case", choices=["framing", "control", "light"])
    ap.add_argument("--veerd", required=True)
    ap.add_argument("--veerctl", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tag", default="c")
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--warm", type=int, default=45)
    ap.add_argument("--restart", type=int, default=30)
    ap.add_argument("--policies", type=int, default=0, help="per direction between nodes 1 and 2")
    ap.add_argument("--also", type=int, nargs="*", default=[], help="more nodes with sessions to 2")
    ap.add_argument("--mesh", type=int, default=0, help="full mesh of N nodes instead of the diamond")
    a = ap.parse_args()
    a.work = f"/tmp/veer-r2m-{a.tag}"
    os.makedirs(a.out, exist_ok=True)
    load0 = os.getloadavg()[0]
    out = {"framing": framing, "control": control, "light": light}[a.case](a)
    out["args"] = {k: v for k, v in vars(a).items() if k not in ("veerd", "veerctl", "out", "work")}
    out["loadavg"] = [load0, os.getloadavg()[0]]
    with open(f"{a.out}/{a.tag}.json", "w") as f:
        json.dump(out, f)
    for key, parts in out.get("summary", {}).items():
        for phase, s in parts.items():
            print(key, phase, json.dumps(s))
    print({k: out.get(k) for k in ("wire_epoch_v3", "sbfd_up", "loadavg")})


if __name__ == "__main__":
    main()
