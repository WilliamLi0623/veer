#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Measurement-window arithmetic of the scale bench.

veerd re-originates its EdgeLSA every `refresh_period_ticks` sec_ticks, and peers' relayed copies
land just after a tick edge: after the app counters are frozen, before netdev is read. A t0..t1
window of a whole number of periods carries the same phase at both ends, so that burst cancels in
G2 and every window holds the same number of bursts (G5).

CLI: window.py sample-until <cell-json> <raw-dir>  (unix ms at which RSS sampling must stop)
"""

import json
import re
import sys
import time
from pathlib import Path

HB_RE = re.compile(r"^te_heartbeat_unix_ms\s+(\d+)", re.M)
# Sampling ends this long before the earliest target edge (one 100-node sample takes under 2 s).
SAMPLE_LEAD_MS = 2000
# How far from a whole number of seconds a window may be. Both ends are read within milliseconds of a
# 1 s tick, and recorded windows stay within 2 ms; an edge later than this waits for the next one.
TOLERANCE_MS = 100


def read_hb(prom_txt: str) -> int:
    m = HB_RE.search(prom_txt)
    return int(m.group(1)) if m else 0


def refresh_period_ticks(cell: dict) -> int:
    """Same clamp as veerd's sec_tick: min(lsa_full_refresh_s, max(lsa_ttl_s / 2, 1))."""
    refresh = int(cell.get("lsa_full_refresh_s", 4))
    return max(1, min(refresh, max(int(cell.get("lsa_ttl_s", 10)) // 2, 1)))


def target_ticks(measure_s: int, period: int) -> int:
    """Multiple of `period` nearest to measure_s (ties round up), at least one period."""
    return max(1, (int(measure_s) + period // 2) // period) * period


def window_ticks(hb0_ms: float, hb_ms: float) -> int:
    return round((hb_ms - hb0_ms) / 1000.0)


def closes_window(hb0_ms: float, hb_ms: float, target: int, period: int) -> bool:
    ticks = window_ticks(hb0_ms, hb_ms)
    on_edge = abs(hb_ms - hb0_ms - ticks * 1000) <= TOLERANCE_MS
    return on_edge and ticks >= target and ticks % period == 0


def wait_closing_edge(fetch, hb_of, hb0_ms, target, period, sleep=time.sleep, clock=time.time):
    """Returns (sample, aligned): the first sample whose publish was observed and closes the window.

    An edge is only accepted when seen changing, so the netdev read that follows lags it by
    milliseconds; a missed edge therefore moves on to the next multiple of `period`.
    """
    sleep(max(0.0, (hb0_ms + target * 1000 - 500) / 1000.0 - clock()))
    sample = fetch()
    prev = hb_of(sample)
    deadline = clock() + 3 * period + 2
    while clock() < deadline:
        sleep(0.005)
        cand = fetch()
        hb = hb_of(cand)
        if hb > prev:
            sample, prev = cand, hb
            if closes_window(hb0_ms, hb, target, period):
                return sample, True
            sleep(0.5)  # the next edge is about 1 s away
    return sample, False


def sample_until_ms(cell: dict, raw_dir: Path) -> int:
    target = target_ticks(cell["measure_s"], refresh_period_ticks(cell))
    hb0 = min(
        read_hb((Path(raw_dir) / f"t0_n{i}.prom").read_text(encoding="utf-8"))
        for i in range(1, int(cell["nodes"]) + 1)
    )
    return hb0 + target * 1000 - SAMPLE_LEAD_MS


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "sample-until":
        sys.exit("usage: window.py sample-until <cell-json> <raw-dir>")
    print(sample_until_ms(json.loads(sys.argv[2]), Path(sys.argv[3])))
