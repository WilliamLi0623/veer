#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Statistical analyzer for Veer A/B benchmark raw CSV datasets.

Reads trial directories produced by `bench/ab/run.sh`, computes per-direction
p50/p95/p99/p99.9 one-way delay (ms), packet loss (%), maximum continuous outage (ms),
time-to-steer after fault onset (ms), route switch counts (total and unnecessary
switches on the non-degraded direction), wrong route-seconds, cumulative latency regret,
and seeded bootstrap 95% confidence intervals.

Publishes EVERY executed cell unconditionally (including ties and losses).
"""

import argparse
import csv
import json
import math
import pathlib
import random
import statistics
import sys
from collections import defaultdict

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import manifest as bench_manifest  # noqa: E402


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo))


def bootstrap_ci(values, seed=20261220, samples=1000, alpha=0.05):
    clean = [float(v) for v in values if v is not None and math.isfinite(v)]
    if not clean:
        return None
    if len(clean) == 1:
        return [round(clean[0], 3), round(clean[0], 3)]
    rng = random.Random(seed)
    n = len(clean)
    medians = []
    for _ in range(samples):
        resample = [clean[rng.randrange(n)] for _ in range(n)]
        medians.append(statistics.median(resample))
    medians.sort()
    lo = percentile(medians, 100.0 * (alpha / 2.0))
    hi = percentile(medians, 100.0 * (1.0 - alpha / 2.0))
    return [round(lo, 3), round(hi, 3)]


def load_sent_csv(path):
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append((int(r["seq"]), int(r["tx_ns"])))
    return rows


def load_recv_csv(path):
    by_seq = {}
    with open(path, "r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            by_seq[int(r["seq"])] = (int(r["tx_ns"]), int(r["rx_ns"]), float(r["owd_ms"]))
    return by_seq


def analyze_direction(sent_rows, recv_map, fault_start_ns, fault_end_ns, oracle_ms, pps):
    """Computes metrics over the active fault window [fault_start_ns, fault_end_ns]."""
    win_sent = [
        (seq, tx_ns)
        for (seq, tx_ns) in sent_rows
        if fault_start_ns <= tx_ns <= fault_end_ns
    ]
    if not win_sent:
        dur_ms = max(0.0, (fault_end_ns - fault_start_ns) / 1_000_000.0)
        dur_s = dur_ms / 1000.0
        return {
            "sent": 0,
            "recv": 0,
            "loss_pct": 100.0,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "p999_ms": None,
            "max_outage_ms": round(dur_ms, 2),
            "time_to_steer_ms": None,
            "wrong_route_s": round(dur_s, 3),
            "regret_ms_s": round(100.0 * dur_s, 2),
        }

    owds = []
    lost = 0
    dt_s = 1.0 / max(float(pps), 1.0)
    wrong_route_s = 0.0
    regret_ms_s = 0.0

    # Track longest consecutive loss run (in ms).
    outage_start_ns = None
    last_lost_ns = None
    max_outage_ms = 0.0

    # Time-to-steer: first packet after fault_start_ns where 5 consecutive received
    # packets stay within (oracle_ms + 8.0 ms) AND at least one prior degraded/lost
    # sample occurred (or if fault is delay > oracle + 15 ms).
    saw_degraded = False
    good_streak = 0
    first_good_ns = None
    time_to_steer_ms = None
    good_thresh_ms = oracle_ms + 8.0
    bad_thresh_ms = oracle_ms + 15.0

    for seq, tx_ns in win_sent:
        rec = recv_map.get(seq)
        if rec is None:
            lost += 1
            saw_degraded = True
            good_streak = 0
            first_good_ns = None
            wrong_route_s += dt_s
            regret_ms_s += 100.0 * dt_s  # Capped penalty for dropped packet window
            if outage_start_ns is None:
                outage_start_ns = tx_ns
            last_lost_ns = tx_ns
        else:
            if outage_start_ns is not None and last_lost_ns is not None:
                dur_ms = (tx_ns - outage_start_ns) / 1_000_000.0
                if dur_ms > max_outage_ms:
                    max_outage_ms = dur_ms
                outage_start_ns = None
                last_lost_ns = None
            _, _, owd_ms = rec
            owds.append(owd_ms)
            excess = max(0.0, owd_ms - oracle_ms)
            if excess > 8.0:
                wrong_route_s += dt_s
            regret_ms_s += excess * dt_s
            if owd_ms >= bad_thresh_ms:
                saw_degraded = True
                good_streak = 0
                first_good_ns = None
            elif saw_degraded and owd_ms <= good_thresh_ms:
                if good_streak == 0:
                    first_good_ns = tx_ns
                good_streak += 1
                if good_streak >= 5 and time_to_steer_ms is None and first_good_ns is not None:
                    time_to_steer_ms = max(0.0, (first_good_ns - fault_start_ns) / 1_000_000.0)
            else:
                good_streak = 0
                first_good_ns = None

    if outage_start_ns is not None and last_lost_ns is not None:
        dur_ms = ((last_lost_ns - outage_start_ns) / 1_000_000.0) + (1000.0 * dt_s)
        if dur_ms > max_outage_ms:
            max_outage_ms = dur_ms

    owds.sort()
    n_sent = len(win_sent)
    n_recv = len(owds)
    return {
        "sent": n_sent,
        "recv": n_recv,
        "loss_pct": round(100.0 * lost / n_sent, 3),
        "p50_ms": round(percentile(owds, 50.0), 3) if owds else None,
        "p95_ms": round(percentile(owds, 95.0), 3) if owds else None,
        "p99_ms": round(percentile(owds, 99.0), 3) if owds else None,
        "p999_ms": round(percentile(owds, 99.9), 3) if owds else None,
        "max_outage_ms": round(max_outage_ms, 2),
        "time_to_steer_ms": round(time_to_steer_ms, 2) if time_to_steer_ms is not None else None,
        "wrong_route_s": round(wrong_route_s, 3),
        "regret_ms_s": round(regret_ms_s, 2),
    }


def analyze_results_dir(results_dir, bootstrap_samples=1000, legacy=False):
    root = pathlib.Path(results_dir)
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = None

    trial_dirs = sorted(p for p in (root / "trials").glob("*") if p.is_dir())
    if not trial_dirs:
        raise RuntimeError(f"no trial directories found under {root / 'trials'}")

    systems = [
        json.loads(p.read_text(encoding="utf-8"))["system"]
        for p in (td / "trial.json" for td in trial_dirs)
        if p.exists()
    ]
    problems = bench_manifest.validate(
        manifest, bench_manifest.ab_required_roles(systems), require_verified=True
    )
    if problems and not legacy:
        raise bench_manifest.ProvenanceError(
            f"{root / 'manifest.json'}: {'; '.join(problems)}"
            f" (results that predate these fields: {bench_manifest.LEGACY_FLAG})"
        )

    grouped = defaultdict(list)
    all_trials = []

    for td in trial_dirs:
        meta_path = td / "trial.json"
        if not meta_path.exists():
            continue
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        f_start = int(meta["fault_start_ns"])
        f_end = int(meta["fault_end_ns"])
        pps = float(meta.get("probe_pps", 50))
        oracle_ab = float(meta.get("oracle_ab_ms", 20.0))
        oracle_ba = float(meta.get("oracle_ba_ms", 20.0))
        degraded_dir = meta.get("degraded_direction", "none")

        ab_m = analyze_direction(
            load_sent_csv(td / "sent_ab.csv"),
            load_recv_csv(td / "recv_ab.csv"),
            f_start,
            f_end,
            oracle_ab,
            pps,
        )
        ba_m = analyze_direction(
            load_sent_csv(td / "sent_ba.csv"),
            load_recv_csv(td / "recv_ba.csv"),
            f_start,
            f_end,
            oracle_ba,
            pps,
        )

        switches_ab = int(meta.get("switches_ab", 0))
        switches_ba = int(meta.get("switches_ba", 0))
        non_deg_switches = 0
        if degraded_dir == "ba":
            non_deg_switches = switches_ab
        elif degraded_dir == "ab":
            non_deg_switches = switches_ba
        elif degraded_dir == "none":
            non_deg_switches = switches_ab + switches_ba

        rec = {
            "trial_id": td.name,
            "cell_id": meta["cell_id"],
            "cell_name": meta.get("cell_name", meta["cell_id"]),
            "system": meta["system"],
            "repeat": int(meta.get("repeat", 1)),
            "degraded_direction": degraded_dir,
            "ab": ab_m,
            "ba": ba_m,
            "switches_ab": switches_ab,
            "switches_ba": switches_ba,
            "switches_total": switches_ab + switches_ba,
            "non_degraded_dir_switches": non_deg_switches,
        }
        all_trials.append(rec)
        grouped[(rec["cell_id"], rec["system"])].append(rec)

    summary_rows = []
    for (cell_id, system), items in sorted(grouped.items()):
        def med(vals):
            c = [v for v in vals if v is not None]
            return round(statistics.median(c), 3) if c else None

        ab_p50s = [x["ab"]["p50_ms"] for x in items]
        ab_p95s = [x["ab"]["p95_ms"] for x in items]
        ab_p99s = [x["ab"]["p99_ms"] for x in items]
        ba_p50s = [x["ba"]["p50_ms"] for x in items]
        ba_p95s = [x["ba"]["p95_ms"] for x in items]
        ba_p99s = [x["ba"]["p99_ms"] for x in items]
        ba_loss = [x["ba"]["loss_pct"] for x in items]
        ab_loss = [x["ab"]["loss_pct"] for x in items]
        ba_out = [x["ba"]["max_outage_ms"] for x in items]
        ab_out = [x["ab"]["max_outage_ms"] for x in items]
        ba_tts = [x["ba"]["time_to_steer_ms"] for x in items]
        ab_tts = [x["ab"]["time_to_steer_ms"] for x in items]
        regret_tot = [x["ab"]["regret_ms_s"] + x["ba"]["regret_ms_s"] for x in items]
        wrong_s_tot = [x["ab"]["wrong_route_s"] + x["ba"]["wrong_route_s"] for x in items]
        sw_tot = [x["switches_total"] for x in items]
        non_deg_sw = [x["non_degraded_dir_switches"] for x in items]

        summary_rows.append({
            "cell_id": cell_id,
            "cell_name": items[0]["cell_name"],
            "system": system,
            "trials": len(items),
            "degraded_direction": items[0]["degraded_direction"],
            "ab_p50_ms": med(ab_p50s),
            "ab_p50_ci95": bootstrap_ci(ab_p50s, samples=bootstrap_samples),
            "ab_p95_ms": med(ab_p95s),
            "ab_p99_ms": med(ab_p99s),
            "ab_loss_pct": med(ab_loss),
            "ab_max_outage_ms": med(ab_out),
            "ab_time_to_steer_ms": med(ab_tts),
            "ba_p50_ms": med(ba_p50s),
            "ba_p50_ci95": bootstrap_ci(ba_p50s, samples=bootstrap_samples),
            "ba_p95_ms": med(ba_p95s),
            "ba_p99_ms": med(ba_p99s),
            "ba_loss_pct": med(ba_loss),
            "ba_max_outage_ms": med(ba_out),
            "ba_time_to_steer_ms": med(ba_tts),
            "switches_total_median": med(sw_tot),
            "non_degraded_dir_switches_median": med(non_deg_sw),
            "wrong_route_s_median": med(wrong_s_tot),
            "regret_ms_s_median": med(regret_tot),
            "regret_ms_s_ci95": bootstrap_ci(regret_tot, samples=bootstrap_samples),
        })

    out = {
        "manifest": manifest or {},
        "provenance_problems": problems,
        "trials_count": len(all_trials),
        "summary": summary_rows,
        "trials": all_trials,
    }
    return out


def render_markdown(report):
    m = report["manifest"]
    lines = [
        "# Veer A/B Benchmark Summary",
        "",
        f"- Kernel: `{m.get('uname', 'unknown')}`",
        f"- Seed: `{m.get('seed', 'unknown')}` | Mode: `{m.get('mode', 'full')}` | Trials: `{report['trials_count']}`",
        "- All executed cells are reported unconditionally (including ties and losses).",
        "",
        *bench_manifest.provenance_lines(m, report["provenance_problems"]),
        "| Cell | System | N | A->B p50/p95 (ms) | A->B loss (%) | B->A p50/p95 (ms) | B->A loss (%) | B->A max outage (ms) | Time-to-steer (ms) | Switches (non-deg) | Regret (ms*s) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    def fmt(v, suffix=""):
        return "n/a" if v is None else f"{v:.2f}{suffix}"

    for r in report["summary"]:
        tts = r["ba_time_to_steer_ms"] if r["degraded_direction"] == "ba" else (
            r["ab_time_to_steer_ms"] if r["degraded_direction"] == "ab" else r["ba_time_to_steer_ms"]
        )
        lines.append(
            f"| {r['cell_id']} ({r['cell_name']}) | `{r['system']}` | {r['trials']} "
            f"| {fmt(r['ab_p50_ms'])} / {fmt(r['ab_p95_ms'])} | {fmt(r['ab_loss_pct'])} "
            f"| {fmt(r['ba_p50_ms'])} / {fmt(r['ba_p95_ms'])} | {fmt(r['ba_loss_pct'])} "
            f"| {fmt(r['ba_max_outage_ms'])} | {fmt(tts)} "
            f"| {r['switches_total_median']} ({r['non_degraded_dir_switches_median']}) "
            f"| {fmt(r['regret_ms_s_median'])} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_self_test():
    # Synthetic check: 20 packets at 50 pps (20 ms spacing).
    # First 5 packets degraded at 100 ms, next 3 dropped (60 ms outage), remaining 12 steered to 30 ms.
    t0 = 1_000_000_000
    step = 20_000_000
    sent = [(i + 1, t0 + i * step) for i in range(20)]
    recv = {}
    for seq, tx in sent:
        if seq <= 5:
            recv[seq] = (tx, tx + 100_000_000, 100.0)
        elif seq <= 8:
            continue  # 3 lost packets
        else:
            recv[seq] = (tx, tx + 30_000_000, 30.0)
    res = analyze_direction(sent, recv, t0, t0 + 19 * step, 30.0, 50.0)
    assert res["sent"] == 20 and res["recv"] == 17, res
    assert abs(res["loss_pct"] - 15.0) < 0.01, res
    assert abs(res["p50_ms"] - 30.0) < 0.01, res
    assert abs(res["max_outage_ms"] - 60.0) < 0.5, res
    assert abs(res["time_to_steer_ms"] - 160.0) < 0.5, res
    ci = bootstrap_ci([29.8, 30.1, 30.0, 30.2, 29.9], samples=200)
    assert ci is not None and ci[0] <= 30.0 <= ci[1], ci
    print("ANALYZE_SELF_TEST_OK")


def main():
    ap = argparse.ArgumentParser(description="Analyze Veer A/B benchmark raw CSV outputs.")
    ap.add_argument("--dir", help="Results directory containing manifest.json and trials/")
    ap.add_argument("--bootstrap", type=int, default=1000, help="Bootstrap resample count")
    ap.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")
    ap.add_argument(
        bench_manifest.LEGACY_FLAG,
        dest="legacy",
        action="store_true",
        help="Read-only: report results with incomplete provenance as UNVERIFIED and write nothing",
    )
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.dir:
        ap.error("--dir <results_dir> is required unless --self-test is set")

    try:
        report = analyze_results_dir(args.dir, bootstrap_samples=args.bootstrap, legacy=args.legacy)
    except bench_manifest.ProvenanceError as e:
        print(f"ERROR: bench provenance: {e}", file=sys.stderr)
        raise SystemExit(1)
    md = render_markdown(report)
    if not args.legacy:
        root = pathlib.Path(args.dir)
        (root / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (root / "summary.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
