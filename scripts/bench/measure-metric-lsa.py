#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""MetricLsa re-send rate on a 4-node veer/v3 full mesh over real WireGuard.

  run:      sudo python3 measure-metric-lsa.py run --veerd BIN --veerctl BIN --out DIR
  analyze:  python3 measure-metric-lsa.py analyze DIR

`run` needs a veerd built with scripts/bench/metric-lsa-samples.patch (`git apply`, build, then
`git apply -R`): it prints what each 1 s tick offered to the MetricLsa. Every underlay veth has a
netem rate limit, so a load near or above it queues. Loads run 1->2, 2->3, 3->4 and 4->1.
`analyze` replays the daemon's significance rule and origination limiter over those samples, checks
the replay against what was sent, and replays the candidate rules over the same samples.
"""
import argparse, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
MESH = [(1, 2), (1, 3), (1, 4), (2, 3), (2, 4), (3, 4)]
NODES = 4
# name: (netem, capacity_mbps, load Mbit/s while on, on_s, off_s)
BASE = "delay 0.2ms rate 50mbit limit 100"
SCENARIOS = {
    "idle": (BASE, 50, 0, 1, 0),
    "idle_jitter": ("delay 3ms 2ms rate 50mbit limit 100", 50, 0, 1, 0),
    "steady_30of50": (BASE, 50, 30, 1, 0),
    "burst_45_1on3off": (BASE, 50, 45, 1, 3),
    "burst_45_1on1off": (BASE, 50, 45, 1, 1),
    "burst_45_1on9off": (BASE, 50, 45, 1, 9),
    "burst_45_5on5off": (BASE, 50, 45, 5, 5),
    "over_70_1on3off": (BASE, 50, 70, 1, 3),
    "burst_45_1on3off_jitter": ("delay 3ms 2ms rate 50mbit limit 100", 50, 45, 1, 3),
    "slow8_7_1on3off": ("delay 0.2ms rate 8mbit limit 30", 8, 7, 1, 3),
}


def run(a):
    from wglab import Lab
    labs, loads, out = {}, [], {}
    names = a.only or list(SCENARIOS)
    load0 = os.getloadavg()[0]
    try:
        for index, name in enumerate(names):
            netem, capacity, mbit, on, off = SCENARIOS[name]
            lab = Lab(f"m{index}", NODES, MESH, f"{a.out}/{name}", a.veerd, a.veerctl,
                      netem=netem, capacity=capacity)
            labs[name] = lab
            lab.build()
            for n in lab.nodes:
                lab.start(n)
        for lab in labs.values():
            lab.wait_v3()
        for name, lab in labs.items():
            _, _, mbit, on, off = SCENARIOS[name]
            if not mbit:
                continue
            for n in lab.nodes:
                peer = n % NODES + 1
                link = MESH.index(tuple(sorted((n, peer)))) + 1
                host = 2 if n < peer else 1  # the peer's address on that link
                ns = ["ip", "netns", "exec"]
                loads.append(subprocess.Popen(
                    ns + [lab.ns(peer), "python3", f"{HERE}/udpload.py", "sink", "7000"]))
                loads.append(subprocess.Popen(
                    ns + [lab.ns(n), "python3", f"{HERE}/udpload.py", "send",
                          f"10.98.{link}.{host}", "7000", "1372", str(mbit * 1e6 / 8 / 1372),
                          str(a.warm + a.seconds + 30), str(on), str(off)]))
        time.sleep(a.warm)

        def snapshot():
            return {name: {n: {"log": os.path.getsize(f"{lab.work}/n{n}.log"),
                               "metrics": lab.metrics(n)} for n in lab.nodes}
                    for name, lab in labs.items()}

        start, t0 = snapshot(), time.monotonic()
        time.sleep(a.seconds)
        end, seconds = snapshot(), time.monotonic() - t0
        for name in names:
            out[name] = {"seconds": seconds, "nodes": {}}
            for n in range(1, NODES + 1):
                before, after = start[name][n], end[name][n]
                delta = {k: v - before["metrics"].get(k, 0) for k, v in after["metrics"].items()
                         if k.startswith(("te_control_tx_", "te_lsa_origination"))}
                out[name]["nodes"][n] = {"window": [before["log"], after["log"]], "tx": delta}
    finally:
        for p in loads:
            p.kill()
        for lab in labs.values():
            lab.close()
    out["loadavg"] = [load0, os.getloadavg()[0]]
    with open(f"{a.out}/run.json", "w") as f:
        json.dump(out, f)
    print("done", names, "loadavg", out["loadavg"])


FIELDS = ("peer", "flags", "epoch", "raw", "base", "p95", "jitter", "loss_long", "loss_short",
          "residual", "slope")


def parse(text):
    return [dict(zip(FIELDS, map(int, e.split(",")))) for e in text.split(";") if e]


def ticks(path, window):
    """[(in_window, kind, now_ms, mono_s, logged_sent, entries)] in log order."""
    out, offset = [], 0
    with open(path, "rb") as f:
        for raw in f:
            inside = window[0] <= offset < window[1]
            offset += len(raw)
            w = raw.decode(errors="replace").split()
            if w[:1] == ["MS"] and len(w) == 6:
                out.append((inside, "tick", int(w[1]), int(w[2]), w[4] == "1", parse(w[5])))
            elif w[:1] == ["MA"]:
                out.append((inside, "anchor", None, int(w[1]), None, parse(w[2])))
    return out


def usable(slope):
    return 0 if abs(slope) > 525_000 else max(-500_000, min(500_000, slope))


def triggers(prev, m, dt, rule):
    """Names of the fields that make `m` differ from what was sent as `prev`."""
    at = lambda key: prev[key] + usable(prev["slope"]) * max(0, min(600, dt))
    hit = []
    for name, diff in (("raw", m["raw"] - at("raw")), ("base", m["base"] - at("base")),
                       ("p95", m["p95"] - at("p95")),
                       ("raw_minus_base", (m["raw"] - m["base"]) - (at("raw") - at("base")))):
        if abs(diff) >= 5_000_000:
            hit.append(name)
    jitter = abs(m["jitter"] - prev["jitter"])
    if jitter >= max(1_000, prev["jitter"] * rule.get("jitter_rel", 0)):
        hit.append("jitter")
    residual = abs(m["residual"] - prev["residual"])
    if residual >= rule.get("residual_x10", lambda m: 100)(m):
        hit.append("residual")
    if abs(m["loss_short"] - prev["loss_short"]) >= 30_000:
        hit.append("loss_short")
    if abs(m["loss_long"] - prev["loss_long"]) >= 5_000:
        hit.append("loss_long")
    return hit


def replay(events, rule, capacity, refresh_s=30, min_ms=2000, max_ms=4000):
    """Runs the originator over the recorded samples. Returns counts inside the window."""
    anchor, last_tx_s, last_ms, cur = {}, 0, None, min_ms
    max_ms = rule.get("max_ms", max_ms)
    stats = {"sent": 0, "refresh": 0, "delta": 0, "flags": 0, "suppressed": 0, "fields": {},
             "sole": {}, "mismatch": 0, "ticks": 0, "stale_ticks": 0, "edges": 0, "over": 0,
             "under": 0, "loss_waits": {}}
    slopes, recent, waiting = {}, {}, {}
    tenth = capacity  # residual fields are Mbps x 10, so this is a tenth of the capacity
    for inside, kind, now_ms, mono_s, logged, entries in events:
        if kind == "anchor":
            # An urgent EdgeLsa: it moves the comparison point and the limiter's last send.
            for m in entries:
                sent = dict(m, slope=slopes.get(m["peer"], 0))
                if rule.get("residual_window"):
                    # The rule puts the same minimum into this frame.
                    sent["residual"] = min([m["residual"], *recent.get(m["peer"], [])])
                anchor[m["peer"]] = (sent, mono_s)
            last_ms = mono_s * 1000
            continue
        slopes.update((m["peer"], m["slope"]) for m in entries)
        actual = entries
        if window := rule.get("residual_window"):
            # Advertise the lowest residual of the last `window` ticks.
            entries = []
            for m in actual:
                ring = recent.setdefault(m["peer"], [])
                ring.append(m["residual"])
                del ring[:-window]
                entries.append(dict(m, residual=min(ring)))
        due = last_tx_s == 0 or mono_s - last_tx_s >= refresh_s
        flags, fields = False, set()
        if not due:
            for m in entries:
                if m["peer"] not in anchor:
                    flags = True
                    continue
                prev, sent_s = anchor[m["peer"]]
                if prev["flags"] != m["flags"]:
                    flags = True
                else:
                    fields.update(triggers(prev, m, mono_s - sent_s, rule))
        trig = "flags" if flags else "refresh" if due else "delta" if fields else None
        send = False
        if trig in ("flags", "refresh"):
            send, last_ms = True, now_ms
        elif trig == "delta":
            # OriginationLimiter, or a rule that keeps backing off until a quiet spell.
            if last_ms is None:
                send, last_ms, cur = True, now_ms, min_ms
            elif now_ms - last_ms >= cur:
                reset_after = rule.get("reset_after_ms", lambda c: 2 * c)(cur)
                cur = min(cur * 2, max_ms) if now_ms - last_ms < reset_after else min_ms
                send, last_ms = True, now_ms
        if inside:
            stats["ticks"] += 1
            stats["mismatch"] += send != logged
            # A tick that wanted to tell the mesh something and could not.
            stats["stale_ticks"] += trig == "delta" and not send
            if send:
                stats["sent"] += 1
                stats[trig] += 1
                if trig == "delta":
                    for f in fields:
                        stats["fields"][f] = stats["fields"].get(f, 0) + 1
                    if len(fields) == 1:
                        only = next(iter(fields))
                        stats["sole"][only] = stats["sole"].get(only, 0) + 1
        if send:
            last_tx_s = mono_s
            for m in entries:
                anchor[m["peer"]] = (m, mono_s)
        # What the mesh holds after this tick against what this node measured.
        for m in actual:
            held = anchor.get(m["peer"])
            if held is None:
                continue
            loss = abs(m["loss_short"] - held[0]["loss_short"]) >= 30_000 \
                or abs(m["loss_long"] - held[0]["loss_long"]) >= 5_000
            waiting[m["peer"]] = waiting.get(m["peer"], 0) + 1 if loss else 0
            if inside:
                stats["edges"] += 1
                stats["over"] += held[0]["residual"] - m["residual"] >= tenth
                stats["under"] += m["residual"] - held[0]["residual"] >= tenth
                key = waiting[m["peer"]]
                stats["loss_waits"][key] = stats["loss_waits"].get(key, 0) + 1
    return stats


# Candidate rules, replayed over the same samples. "current" must show no mismatch.
def rules(capacity):
    tenth = capacity  # Mbps x 10
    relative = lambda m: min(100, max(10, tenth))  # a tenth of capacity, 1..=10 Mbps
    slow = {"max_ms": 30_000, "reset_after_ms": lambda cur: max(60_000, 2 * cur)}
    return {
        "current": {},
        "limiter_30s": {"max_ms": 30_000},
        "limiter_30s_sticky": slow,
        "limiter_8s": {"max_ms": 8_000, "reset_after_ms": lambda cur: 2 * cur + 2_000},
        "relative_thresholds": {"jitter_rel": 0.5, "residual_x10": relative},
        "residual_min5": {"residual_window": 5},
        "residual_min10": {"residual_window": 10},
        "residual_min10_relative": {"residual_window": 10, "residual_x10": relative},
    }


def analyze(a):
    with open(f"{a.dir}/run.json") as f:
        run_ = json.load(f)
    result = {}
    for name in run_:
        if name == "loadavg":
            continue
        seconds, nodes = run_[name]["seconds"], run_[name]["nodes"]
        capacity = SCENARIOS[name][1]
        per_rule = {}
        for rule_name, rule in rules(capacity).items():
            total = {}
            for node, info in nodes.items():
                s = replay(ticks(f"{a.dir}/{name}/n{node}.log", info["window"]), rule, capacity)
                for k, v in s.items():
                    if isinstance(v, dict):
                        for kk, vv in v.items():
                            total.setdefault(k, {})[kk] = total.get(k, {}).get(kk, 0) + vv
                    else:
                        total[k] = total.get(k, 0) + v
            minutes = seconds / 60 * len(nodes)
            per_rule[rule_name] = {
                "per_min_per_node": round(total["sent"] / minutes, 1),
                "delta": total["delta"], "refresh": total["refresh"], "flags": total["flags"],
                "fields": total.get("fields", {}), "sole": total.get("sole", {}),
                "stale_pct": round(100 * total["stale_ticks"] / max(total["ticks"], 1), 1),
                "residual_overstated_pct": round(100 * total["over"] / max(total["edges"], 1), 1),
                "residual_understated_pct": round(100 * total["under"] / max(total["edges"], 1), 1),
                "loss_wait_max_s": max(total.get("loss_waits") or {0: 0}),
                "mismatch": total["mismatch"]}
        # Measured control bytes (UDP payload), per node per minute.
        tx = {}
        for info in nodes.values():
            for key, value in info["tx"].items():
                if key.startswith("te_control_tx_"):
                    metric, labels = key.split("{", 1)
                    kind = labels.split('"')[1]
                    unit = "bytes" if "bytes" in metric else "frames"
                    tx[(kind, unit)] = tx.get((kind, unit), 0) + value
        result[name] = {"seconds": round(seconds), "rules": per_rule,
                        "tx_per_node_min": {f"{k}_{u}": round(v / (seconds / 60) / len(nodes))
                                            for (k, u), v in tx.items() if v}}
    print(json.dumps({"loadavg": run_["loadavg"], "scenarios": result}, indent=1))
    wrong = {n: r["rules"]["current"]["mismatch"] for n, r in result.items()
             if r["rules"]["current"]["mismatch"]}
    if wrong:
        sys.exit(f"the replay of the current rule does not match what was sent: {wrong}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--veerd", required=True)
    r.add_argument("--veerctl", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--warm", type=int, default=60)
    r.add_argument("--seconds", type=int, default=120)
    r.add_argument("--only", nargs="*")
    an = sub.add_parser("analyze")
    an.add_argument("dir")
    a = ap.parse_args()
    {"run": run, "analyze": analyze}[a.cmd](a)


if __name__ == "__main__":
    main()
