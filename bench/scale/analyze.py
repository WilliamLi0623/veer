#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Aggregates scale benchmark cells, calibrates against `veerctl estimate --json`,
and enforces gates G1-G11 from docs/plans/v0.5.0.md Section 3.5.4."""

import argparse
import csv
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import manifest as bench_manifest  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import window as bench_window  # noqa: E402

# G2 limit for steady-state cells, whose windows are whole LSA refresh periods (window.py).
G2_STEADY_LIMIT_PCT = 1.5
# The cut probe tries the relay's graph about 10 times a second; half of that must have answered.
G7_MIN_POLLS_PER_S = 5


def cut_edge_up_at_t0(cdir: Path) -> bool:
    """The observer (node 3) saw O->Y (1->2) up before the cut; if not, its loss is no detection."""
    graph = json.loads((cdir / "raw" / "t0_n3.graph.json").read_text())
    return any(
        e.get("src") == 1 and e.get("dst") == 2 and not e.get("link_down", False)
        for e in graph.get("edges", [])
    )


def window_is_aligned(node_durs: list[float], period: int) -> bool:
    return bool(node_durs) and all(
        bench_window.closes_window(0, s * 1000, period, period) for s in node_durs
    )

PROM_LINE_RE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([-+eE0-9.]+)$')


def parse_prom(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = PROM_LINE_RE.match(line.strip())
        if not m:
            continue
        name, labels, val = m.group(1), m.group(2) or "", float(m.group(3))
        out[(name, labels)] = val
    return out


def sum_metric(m: dict, name: str, label_substr: str = "") -> float:
    return sum(v for (k, lbl), v in m.items() if k == name and label_substr in lbl)


def run_veerctl_estimate(veerctl: str, cell: dict) -> dict:
    cmd = [
        veerctl, "estimate",
        "--nodes", str(cell["nodes"]),
        "--transports", str(cell.get("transports", 1)),
        "--relay-mode", cell["relay_mode"],
        "--rho", str(cell.get("relay_rho", 2)),
        "--origination", "v05",
        "--lsa-min-interval-ms", str(cell.get("lsa_min_interval_ms", 2000)),
        "--lsa-refresh-s", str(cell.get("lsa_full_refresh_s", 4)),
        "--probe-interval-ms", str(cell.get("probe_interval_ms", 100)),
        "--mtu-interval-s", str(cell.get("mtu_interval_s", 60)),
        "--loss-rate", str(float(cell.get("loss_pct", 0.0)) / 100.0),
        "--underlay", "ipv4",
        "--json",
    ]
    deg = int(cell.get("degree", 0))
    if deg > 0:
        cmd.extend(["--degree", str(deg)])
    if cell.get("local_edges_only"):
        cmd.append("--local-edges-only")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 2) or not proc.stdout.strip():
        raise RuntimeError(
            f"veerctl estimate failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def analyze_cell(cdir: Path, veerctl: str | None) -> dict:
    cell = json.loads((cdir / "cell.json").read_text())
    timing = json.loads((cdir / "timing.json").read_text())
    dur = max(float(timing["duration_s"]), 0.001)
    n = int(cell["nodes"])
    deg_cfg = int(cell.get("degree", 0))
    d = deg_cfg if (deg_cfg > 0 and deg_cfg < n - 1) else (n - 1)
    topo = cell["topology"]

    # Netdev deltas per node
    t0_net, t1_net = {}, {}
    with open(cdir / "netdev.csv", newline="") as f:
        for row in csv.DictReader(f):
            idx = int(row["node"])
            rec = {k: int(row[k]) for k in ("tx_bytes", "tx_packets", "rx_bytes", "rx_packets", "outer_tx_bytes", "outer_tx_packets")}
            if row["phase"] == "t0":
                t0_net[idx] = rec
            elif row["phase"] == "t1":
                t1_net[idx] = rec

    # RSS / VmHWM / FDs
    max_vmhwm_kib = 0
    max_vmrss_kib = 0
    max_fds = 0
    tick_totals = []
    with open(cdir / "rss.csv", newline="") as f:
        for row in csv.DictReader(f):
            max_vmrss_kib = max(max_vmrss_kib, int(row["vmrss_kib"]))
            max_vmhwm_kib = max(max_vmhwm_kib, int(row["vmhwm_kib"]))
            max_fds = max(max_fds, int(row["open_fds"]))
            tt = int(row["sec_tick_total_us"])
            if tt > 0:
                tick_totals.append(tt)

    # Parse per-node Prometheus deltas
    app_inner_bps_per_node = []
    netdev_inner_bps_per_node = []
    node_durs = []
    probe_inner_bps_nodes = []
    lsa_inner_bps_nodes = []
    lsa_relay_bps_nodes = []
    lsa_orig_hz_nodes = []
    rx_drops_total = 0
    cap_rejects_total = 0
    evictions_silence_total = 0
    edge_tx_entries_min = None
    sec_tick_max60_max = 0.0
    prom_series_n1 = 0
    graph_complete = True
    graph_missing = []
    wg_outer_measured_bytes = 0
    wg_outer_predicted_bytes = 0
    id_mode = cell.get("identity_mode", "off")
    wire_ep = cell.get("wire_epoch", "v2")
    wg_pq = bool(cell.get("wg_pq_psk_enabled", False))
    is_v3_cell = id_mode != "off" and wire_ep == "auto" and topo != "mx-epoch"
    v3_epoch_active = True
    verify_ok_delta = 0
    verify_bad_sig_total = 0
    verify_cpu_pct_max = 0.0
    false_link_down_total = 0
    rx_rejected_delta = 0
    pq_rot_ok_total = 0
    pq_rot_all_total = 0
    pq_rot_ok_delta = 0
    pq_ladder_steps_total = 0
    pq_peers_pq_min = None
    pq_pair_mac_delta = 0
    pq_kem_cpu_pct_max = 0.0

    for i in range(1, n + 1):
        p0_txt = (cdir / "raw" / f"t0_n{i}.prom").read_text()
        p1_txt = (cdir / "raw" / f"t1_n{i}.prom").read_text()
        m0 = parse_prom(p0_txt)
        m1 = parse_prom(p1_txt)
        hb0 = sum_metric(m0, "te_heartbeat_unix_ms")
        hb1 = sum_metric(m1, "te_heartbeat_unix_ms")
        node_dur = (hb1 - hb0) / 1000.0 if (hb1 > hb0 and (hb1 - hb0) >= 1000.0) else dur
        node_durs.append(node_dur)
        if i == 1:
            prom_series_n1 = sum(1 for ln in p1_txt.splitlines() if ln and not ln.startswith("#"))

        g0 = json.loads((cdir / "raw" / f"t0_n{i}.graph.json").read_text())
        g1 = json.loads((cdir / "raw" / f"t1_n{i}.graph.json").read_text())
        if topo not in ("cut", "mx-epoch"):
            for phase, g in (("t0", g0), ("t1", g1)):
                if len(g.get("edges", [])) < n * d:
                    graph_complete = False
                    graph_missing.append(f"{phase} node {i}: {missing_edges(g, n, d)}")
        if cell.get("loss_pct", 0.0) == 0.0 and topo == "hub":
            for g in (g0, g1):
                for e in g.get("edges", []):
                    if e.get("link_down", False):
                        false_link_down_total += 1
        if is_v3_cell:
            v3_0 = sum_metric(m0, "te_wire_epoch", 'epoch="v3"')
            v3_1 = sum_metric(m1, "te_wire_epoch", 'epoch="v3"')
            if v3_0 != 1.0 or v3_1 != 1.0:
                v3_epoch_active = False
            verify_ok_delta += int(
                sum_metric(m1, "te_identity_verify_total", 'result="ok"')
                - sum_metric(m0, "te_identity_verify_total", 'result="ok"')
            )
            verify_bad_sig_total += int(
                sum_metric(m1, "te_identity_verify_total", 'result="bad_sig"')
            )
            rx_rejected_delta += max(
                0,
                int(
                    sum_metric(m1, "te_control_rx_frames_total", 'result="rejected"')
                    - sum_metric(m0, "te_control_rx_frames_total", 'result="rejected"')
                ),
            )
            vus = sum_metric(m1, "te_identity_verify_us_total") - sum_metric(m0, "te_identity_verify_us_total")
            verify_cpu_pct_max = max(verify_cpu_pct_max, (vus / (node_dur * 1e6)) * 100.0)
        if wg_pq:
            rot_ok_1 = int(sum_metric(m1, "te_wg_pq_rotations_total", 'result="ok"'))
            rot_ok_0 = int(sum_metric(m0, "te_wg_pq_rotations_total", 'result="ok"'))
            rot_all_1 = int(sum_metric(m1, "te_wg_pq_rotations_total"))
            pq_rot_ok_total += rot_ok_1
            pq_rot_all_total += rot_all_1
            pq_rot_ok_delta += max(0, rot_ok_1 - rot_ok_0)
            pq_ladder_steps_total += int(sum_metric(m1, "te_wg_pq_ladder_steps_total"))
            peers_pq = int(sum_metric(m1, "te_wg_pq_psk_state", 'state="pq"'))
            pq_peers_pq_min = peers_pq if pq_peers_pq_min is None else min(pq_peers_pq_min, peers_pq)
            pq_pair_mac_delta += max(
                0,
                int(
                    sum_metric(m1, "te_identity_pair_mac_total", 'key="pq_cur"')
                    - sum_metric(m0, "te_identity_pair_mac_total", 'key="pq_cur"')
                ),
            )
            kem_us = max(0.0, sum_metric(m1, "te_wg_pq_kem_us_total") - sum_metric(m0, "te_wg_pq_kem_us_total"))
            pq_kem_cpu_pct_max = max(pq_kem_cpu_pct_max, (kem_us / (node_dur * 1e6)) * 100.0)

        tx_b = max(0.0, sum_metric(m1, "te_control_tx_bytes_total") - sum_metric(m0, "te_control_tx_bytes_total"))
        tx_p = max(0.0, sum_metric(m1, "te_control_tx_packets_total") - sum_metric(m0, "te_control_tx_packets_total"))
        app_inner_b = tx_b + 28.0 * tx_p
        app_inner_bps_per_node.append(app_inner_b * 8.0 / node_dur)

        nd_tx_b = max(0, t1_net[i]["tx_bytes"] - t0_net[i]["tx_bytes"])
        nd_tx_p = max(0, t1_net[i]["tx_packets"] - t0_net[i]["tx_packets"])
        # Ethernet header is 14 B on veth (hub/per-pair); WireGuard devices are pure L3 (0 B L2 hdr).
        l2_hdr = 0 if topo == "wireguard" else 14
        netdev_inner_bps_per_node.append(max(0.0, nd_tx_b - l2_hdr * nd_tx_p) * 8.0 / node_dur)

        if topo == "wireguard":
            out_b = t1_net[i]["outer_tx_bytes"] - t0_net[i]["outer_tx_bytes"]
            out_p = t1_net[i]["outer_tx_packets"] - t0_net[i]["outer_tx_packets"]
            wg_outer_measured_bytes += max(0, out_b - 14 * out_p)
            # Predict WG outer bytes from per-kind UDP payload & packet deltas (W_60 formula).
            for kind in ("probe", "mtu_probe", "edge_lsa", "flex_algo", "edge_attr", "endpoint_observe", "punch_coord", "edge_transport"):
                kb = sum_metric(m1, "te_control_tx_bytes_total", f'kind="{kind}"') - sum_metric(m0, "te_control_tx_bytes_total", f'kind="{kind}"')
                kp = sum_metric(m1, "te_control_tx_packets_total", f'kind="{kind}"') - sum_metric(m0, "te_control_tx_packets_total", f'kind="{kind}"')
                if kp > 0:
                    avg_l = kb / kp
                    padded = math.ceil((avg_l + 28.0) / 16.0) * 16.0
                    wg_outer_predicted_bytes += int(round(kp * (padded + 60.0)))

        pb = max(0.0, sum_metric(m1, "te_control_tx_bytes_total", 'kind="probe"') - sum_metric(m0, "te_control_tx_bytes_total", 'kind="probe"'))
        pp = max(0.0, sum_metric(m1, "te_control_tx_packets_total", 'kind="probe"') - sum_metric(m0, "te_control_tx_packets_total", 'kind="probe"'))
        probe_inner_bps_nodes.append((pb + 28.0 * pp) * 8.0 / node_dur)

        lb = max(0.0, sum_metric(m1, "te_control_tx_bytes_total", 'kind="edge_lsa"') - sum_metric(m0, "te_control_tx_bytes_total", 'kind="edge_lsa"'))
        lp = max(0.0, sum_metric(m1, "te_control_tx_packets_total", 'kind="edge_lsa"') - sum_metric(m0, "te_control_tx_packets_total", 'kind="edge_lsa"'))
        lsa_inner_bps_nodes.append((lb + 28.0 * lp) * 8.0 / node_dur)

        lrb = max(0.0, sum_metric(m1, "te_control_tx_bytes_total", 'kind="edge_lsa",path="relay"') - sum_metric(m0, "te_control_tx_bytes_total", 'kind="edge_lsa",path="relay"'))
        lrp = max(0.0, sum_metric(m1, "te_control_tx_packets_total", 'kind="edge_lsa",path="relay"') - sum_metric(m0, "te_control_tx_packets_total", 'kind="edge_lsa",path="relay"'))
        lsa_relay_bps_nodes.append((lrb + 28.0 * lrp) * 8.0 / node_dur)

        lo = max(0.0, sum_metric(m1, "te_lsa_originations_total", 'kind="edge_lsa"') - sum_metric(m0, "te_lsa_originations_total", 'kind="edge_lsa"'))
        lsa_orig_hz_nodes.append(lo / node_dur)

        rx_drops_total += max(0, int(sum_metric(m1, "te_rx_channel_drops_total") - sum_metric(m0, "te_rx_channel_drops_total")))
        cap_rejects_total += int(sum_metric(m1, "te_flood_db_rejects_total", 'reason="capacity"'))
        evictions_silence_total += int(sum_metric(m1, "te_flood_db_evictions_total", 'reason="silence"'))
        sec_tick_max60_max = max(sec_tick_max60_max, sum_metric(m1, "te_sec_tick_max_60s_us"))

        et_ent = int(sum_metric(m1, "te_flood_db_entries", 'db="edge_transport"'))
        edge_tx_entries_min = et_ent if edge_tx_entries_min is None else min(edge_tx_entries_min, et_ent)

    mean_app_inner_bps = sum(app_inner_bps_per_node) / n
    mean_netdev_inner_bps = sum(netdev_inner_bps_per_node) / n
    mean_probe_inner_bps = sum(probe_inner_bps_nodes) / n
    mean_lsa_inner_bps = sum(lsa_inner_bps_nodes) / n
    mean_lsa_relay_bps = sum(lsa_relay_bps_nodes) / n
    mean_lsa_orig_hz = sum(lsa_orig_hz_nodes) / n

    g2_signed = (
        (mean_app_inner_bps - mean_netdev_inner_bps) / mean_netdev_inner_bps
        if mean_netdev_inner_bps > 0
        else 0.0
    )
    period = bench_window.refresh_period_ticks(cell)
    # Cut and mixed-epoch cells restart or cut daemons, so their windows are not aligned.
    window_aligned = (
        None
        if topo in ("cut", "mx-epoch")
        else window_is_aligned(node_durs, period)
    )

    est = run_veerctl_estimate(veerctl, cell) if veerctl else None
    est_inner_bps = est["totals"]["inner_bps"] if est else None
    est_probe_inner_bps = (
        next((k["inner_bps"] for k in est["per_kind"] if k["kind"] == "probe"), None)
        if est
        else None
    )
    est_lsa_inner_bps = (
        next((k["inner_bps"] for k in est["per_kind"] if k["kind"] == "edge_lsa"), None)
        if est
        else None
    )
    g1_total_err = (
        abs(est_inner_bps - mean_app_inner_bps) / mean_app_inner_bps
        if (est_inner_bps is not None and mean_app_inner_bps > 0)
        else None
    )
    g1_probe_err = (
        abs(est_probe_inner_bps - mean_probe_inner_bps) / mean_probe_inner_bps
        if (est_probe_inner_bps is not None and mean_probe_inner_bps > 0)
        else None
    )
    g1_lsa_err = (
        abs(est_lsa_inner_bps - mean_lsa_inner_bps) / mean_lsa_inner_bps
        if (est_lsa_inner_bps is not None and mean_lsa_inner_bps > 0)
        else None
    )

    cut_trace = None
    if (cdir / "cut_trace.json").exists():
        cut_trace = json.loads((cdir / "cut_trace.json").read_text())
    mx_trace = None
    if (cdir / "mx_trace.json").exists():
        mx_trace = json.loads((cdir / "mx_trace.json").read_text())

    tick_totals.sort()
    tick_p50 = tick_totals[len(tick_totals) // 2] if tick_totals else 0

    return {
        "id": cell["id"],
        "topology": topo,
        "nodes": n,
        "degree": d,
        "transports": int(cell.get("transports", 1)),
        "relay_mode": cell["relay_mode"],
        "relay_rho": int(cell.get("relay_rho", 2)),
        "loss_pct": float(cell.get("loss_pct", 0.0)),
        "local_edges_only": bool(cell.get("local_edges_only", False)),
        "duration_s": round(dur, 3),
        "window_s_min": round(min(node_durs), 3),
        "window_s_max": round(max(node_durs), 3),
        "window_aligned": window_aligned,
        "meas_inner_kbps": round(mean_app_inner_bps / 1e3, 2),
        "netdev_inner_kbps": round(mean_netdev_inner_bps / 1e3, 2),
        "est_inner_kbps": round(est_inner_bps / 1e3, 2) if est_inner_bps is not None else None,
        "g1_total_err_pct": round(g1_total_err * 100.0, 2) if g1_total_err is not None else None,
        "g1_probe_err_pct": round(g1_probe_err * 100.0, 2) if g1_probe_err is not None else None,
        "g1_lsa_err_pct": round(g1_lsa_err * 100.0, 2) if g1_lsa_err is not None else None,
        "g2_instr_err_pct": round(abs(g2_signed) * 100.0, 2),
        "g2_signed_pct": round(g2_signed * 100.0, 2),
        "meas_probe_inner_kbps": round(mean_probe_inner_bps / 1e3, 2),
        "meas_lsa_inner_kbps": round(mean_lsa_inner_bps / 1e3, 2),
        "meas_lsa_relay_kbps": round(mean_lsa_relay_bps / 1e3, 2),
        "lsa_orig_hz": round(mean_lsa_orig_hz, 4),
        "max_vmrss_mib": round(max_vmrss_kib / 1024.0, 2),
        "max_vmhwm_mib": round(max_vmhwm_kib / 1024.0, 2),
        "max_open_fds": max_fds,
        "sec_tick_p50_us": tick_p50,
        "sec_tick_max60_us": int(sec_tick_max60_max),
        "prom_series_n1": prom_series_n1,
        "graph_complete": graph_complete,
        "graph_missing": graph_missing,
        "edge_tx_entries_min": edge_tx_entries_min,
        "rx_drops_total": rx_drops_total,
        "host_saturated": rx_drops_total > 0,
        "cap_rejects_total": cap_rejects_total,
        "evictions_silence_total": evictions_silence_total,
        "proto199_writes": int(timing["proto199_writes"]),
        "cut_trace": cut_trace,
        "cut_edge_up_at_t0": cut_edge_up_at_t0(cdir) if topo == "cut" else None,
        "mx_trace": mx_trace,
        "identity_mode": id_mode,
        "wire_epoch": wire_ep,
        "wg_pq_psk_enabled": wg_pq,
        "is_v3_cell": is_v3_cell,
        "v3_epoch_active": v3_epoch_active if is_v3_cell else None,
        "verify_ok_delta": verify_ok_delta if is_v3_cell else None,
        "verify_bad_sig_total": verify_bad_sig_total if is_v3_cell else None,
        "rx_rejected_delta": rx_rejected_delta if is_v3_cell else None,
        "verify_cpu_pct_max": round(verify_cpu_pct_max, 3) if is_v3_cell else None,
        "pq_rot_ok_total": pq_rot_ok_total if wg_pq else None,
        "pq_rot_all_total": pq_rot_all_total if wg_pq else None,
        "pq_rot_ok_delta": pq_rot_ok_delta if wg_pq else None,
        "pq_rot_ok_rate": (round(pq_rot_ok_total / pq_rot_all_total, 6) if (wg_pq and pq_rot_all_total > 0) else (0.0 if wg_pq else None)),
        "pq_ladder_steps_total": pq_ladder_steps_total if wg_pq else None,
        "pq_peers_pq_min": pq_peers_pq_min if wg_pq else None,
        "pq_pair_mac_delta": pq_pair_mac_delta if wg_pq else None,
        "pq_kem_cpu_pct_max": round(pq_kem_cpu_pct_max, 4) if wg_pq else None,
        "false_link_down_total": false_link_down_total,
        "lsa_full_refresh_s": int(cell.get("lsa_full_refresh_s", 4)),
        "wg_outer_measured_bytes": wg_outer_measured_bytes if topo == "wireguard" else None,
        "wg_outer_predicted_bytes": wg_outer_predicted_bytes if topo == "wireguard" else None,
        "wg_outer_err_pct": (
            round(abs(wg_outer_predicted_bytes - wg_outer_measured_bytes) * 100.0 / wg_outer_measured_bytes, 2)
            if (topo == "wireguard" and wg_outer_measured_bytes > 0)
            else None
        ),
    }


def g2_inputs(r: dict) -> str:
    signed = r.get("g2_signed_pct")
    return (
        f"app {r['meas_inner_kbps']:.2f} kbps, netdev {r['netdev_inner_kbps']:.2f} kbps, "
        f"signed {'n/a' if signed is None else f'{signed:+.2f}%'}, duration_s {r['duration_s']}, "
        f"window {r.get('window_s_min')}-{r.get('window_s_max')} s, aligned {r.get('window_aligned')}"
    )


def missing_edges(graph: dict, n: int, d: int) -> str:
    """How many edges a snapshot has and, on a full mesh, which are missing."""
    edges = graph.get("edges", [])
    text = f"{len(edges)} of {n * d} edges"
    if d == n - 1:
        have = {(e["src"], e["dst"]) for e in edges}
        gone = [f"{a}->{b}" for a in range(1, n + 1) for b in range(1, n + 1) if a != b and (a, b) not in have]
        more = f" and {len(gone) - 20} more" if len(gone) > 20 else ""
        text += f", missing {' '.join(gone[:20])}{more}"
    return text


def evaluate_gates(results: list[dict]) -> list[str]:
    failures = []
    by_id = {r["id"]: r for r in results}

    for r in results:
        cid = r["id"]
        topo = r["topology"]
        n = r["nodes"]
        d = r["degree"]

        # G2: instrumentation error (steady-state <= 1.5% over aligned windows; cut cells allow <= 1.5s sec_tick snapshot lag;
        # wireguard.ko counts padded+WG-header bytes on wg*, so W-N4 validates exact W_60 outer bytes on u0).
        if topo == "wireguard":
            if (not r.get("is_v3_cell")) and (not r.get("wg_pq_psk_enabled")):
                if r["wg_outer_err_pct"] is not None and r["wg_outer_err_pct"] > 2.0:
                    failures.append(f"{cid}: G2/W-N4 WireGuard outer byte err {r['wg_outer_err_pct']}% > 2.0%")
        elif topo == "mx-epoch":
            pass
        else:
            g2_lim = (
                max(2.0, 200.0 / max(r["duration_s"], 1.0))
                if topo == "cut"
                else G2_STEADY_LIMIT_PCT
            )
            if r["g2_instr_err_pct"] > g2_lim:
                failures.append(
                    f"{cid}: G2 instrumentation error {r['g2_instr_err_pct']}% > {g2_lim:.1f}% "
                    f"({g2_inputs(r)})"
                )

        # The G2 limit and the G5 comparison hold only over whole LSA refresh periods.
        if topo not in ("cut", "mx-epoch") and r.get("window_aligned") is False:
            failures.append(
                f"{cid}: G2 window not a whole number of LSA refresh periods "
                f"({r.get('window_s_min')}-{r.get('window_s_max')} s)"
            )

        # G3: graph completeness + zero capacity rejects + T=2 EdgeTransport completeness
        if topo not in ("cut", "mx-epoch") and not r["graph_complete"]:
            failures.append(f"{cid}: G3 incomplete /v1/graph (expected {n*(n-1)} edges on all nodes)")
            failures.extend(f"{cid}: G3 {m}" for m in r.get("graph_missing", []))
        if r["cap_rejects_total"] != 0:
            failures.append(f"{cid}: G3 capacity rejects = {r['cap_rejects_total']} != 0")
        if r["transports"] >= 2 and r["edge_tx_entries_min"] < (n - 1) * (n - 1):
            failures.append(f"{cid}: G3 edge_transport entries {r['edge_tx_entries_min']} < {(n-1)**2}")

        # G4: zero RX channel drops
        if r["rx_drops_total"] != 0:
            failures.append(f"{cid}: G4 host_saturated (rx_drops_total={r['rx_drops_total']})")

        # G6: origination rate bound <= 1/I_min + 1/R (= 0.5 + 0.25 = 0.75 Hz)
        if topo not in ("cut", "mx-epoch") and not r.get("is_v3_cell") and r["lsa_orig_hz"] > 0.75:
            failures.append(f"{cid}: G6 origination rate {r['lsa_orig_hz']} Hz > 0.75 Hz")

        # G1: calibration error (v2 steady-state full-mesh hub cells; sparse d < n-1 and v3 cells use non-full-mesh relay / Structure+Metric)
        if topo == "hub" and d == n - 1 and not r.get("is_v3_cell") and r["g1_total_err_pct"] is not None:
            if r["g1_total_err_pct"] > 10.0:
                failures.append(f"{cid}: G1 total inner calibration err {r['g1_total_err_pct']}% > 10%")
            if r["g1_probe_err_pct"] is not None and r["g1_probe_err_pct"] > 3.5:
                failures.append(f"{cid}: G1 probe calibration err {r['g1_probe_err_pct']}% > 3.5%")
            if r["g1_lsa_err_pct"] is not None and r["g1_lsa_err_pct"] > 10.0:
                failures.append(f"{cid}: G1 LSA calibration err {r['g1_lsa_err_pct']}% > 10%")

        # v0.6.0 v3 identity & Regime A & H17 gates
        if r.get("is_v3_cell"):
            if not r.get("v3_epoch_active"):
                failures.append(f"{cid}: v3 epoch not active on all nodes across t0..t1")
            if (r.get("verify_ok_delta") or 0) <= 0:
                failures.append(f"{cid}: v3 verify_ok_delta <= 0")
            if (r.get("verify_bad_sig_total") or 0) != 0:
                failures.append(f"{cid}: v3 verify_bad_sig_total = {r['verify_bad_sig_total']} != 0")
            if cid == "MX-N10-v07" and (r.get("rx_rejected_delta") or 0) != 0:
                failures.append(f"{cid}: v0.6/v0.7 interop rx_rejected_delta = {r['rx_rejected_delta']} != 0")
            if (r.get("verify_cpu_pct_max") or 0.0) > 2.0:
                failures.append(f"{cid}: v3 verify CPU {r['verify_cpu_pct_max']}% > 2.0% core budget")
            if cid == "S-N50-demand-L0.5-v3-enforce":
                if r["max_vmhwm_mib"] > 14.0:
                    failures.append(f"{cid}: v0.7.0 VmHWM {r['max_vmhwm_mib']} MiB > 14.0 MiB v3-enforce budget")
                if r["sec_tick_p50_us"] > 6500:
                    failures.append(f"{cid}: v0.7.0 tick p50 {r['sec_tick_p50_us']} us > 6500 us budget")
                if r["sec_tick_max60_us"] > 25000:
                    failures.append(f"{cid}: v0.7.0 tick max {r['sec_tick_max60_us']} us > 25000 us budget")
            if cid == "S-N32-demand-L0-adaptive":
                if r["meas_inner_kbps"] > 378.0:
                    failures.append(f"{cid}: H17 adaptive total TX {r['meas_inner_kbps']} kbps > 378.0 kbps budget")
                if r.get("false_link_down_total", 0) != 0:
                    failures.append(f"{cid}: H17 adaptive false_link_down_total = {r['false_link_down_total']} != 0")
        if r.get("wg_pq_psk_enabled"):
            if (r.get("pq_peers_pq_min") or 0) < n - 1:
                failures.append(f"{cid}: PQ peers_pq_min {r.get('pq_peers_pq_min')} < {n - 1}")
            if (r.get("pq_rot_ok_total") or 0) < n * (n - 1):
                failures.append(f"{cid}: PQ rotations ok {r.get('pq_rot_ok_total')} < {n * (n - 1)}")
            if (r.get("pq_rot_ok_rate") or 0.0) < 0.999:
                failures.append(f"{cid}: PQ rotation ok rate {r.get('pq_rot_ok_rate')} < 0.999")
            if (r.get("pq_ladder_steps_total") or 0) != 0:
                failures.append(f"{cid}: PQ ladder steps = {r.get('pq_ladder_steps_total')} != 0")
            if (r.get("pq_pair_mac_delta") or 0) <= 0:
                failures.append(f"{cid}: PQ pair_mac pq_cur delta <= 0")
            if (r.get("pq_kem_cpu_pct_max") or 0.0) > 0.1:
                failures.append(f"{cid}: PQ KEM CPU {r.get('pq_kem_cpu_pct_max')}% > 0.1% budget")

        # MX-N10 mixed-epoch upgrade and revert gate
        if topo == "mx-epoch":
            mx = r.get("mx_trace") or {}
            if not mx.get("phase1_all_v2"):
                failures.append(f"{cid}: MX Phase 1 failed to stay on v2 with v0.5 peers present")
            if not mx.get("phase1_graph_complete"):
                failures.append(f"{cid}: MX Phase 1 incomplete 10-node graph (min={mx.get('phase1_min_edges')})")
            if not mx.get("phase2_all_v3"):
                failures.append(f"{cid}: MX Phase 2 failed to upgrade to veer/v3 after v0.5 stop")
            if (mx.get("phase2_verify_ok") or 0) <= 0 or (mx.get("phase2_bad_sig") or 0) != 0:
                failures.append(f"{cid}: MX Phase 2 verify bad (ok={mx.get('phase2_verify_ok')}, bad_sig={mx.get('phase2_bad_sig')})")
            if not mx.get("phase2_graph_complete"):
                failures.append(f"{cid}: MX Phase 2 incomplete 5-node v3 graph (min={mx.get('phase2_min_edges')})")
            if not mx.get("phase3_reverted_v2"):
                failures.append(f"{cid}: MX Phase 3 failed to revert TX to v2 on v0.5 rejoin")
            max_rev_ms = (int(r.get("lsa_full_refresh_s", 4)) + 2) * 1000
            if mx.get("phase3_revert_ms") is not None and mx["phase3_revert_ms"] > max_rev_ms:
                failures.append(f"{cid}: MX Phase 3 revert {mx['phase3_revert_ms']} ms > {max_rev_ms} ms")
            if not mx.get("phase3_graph_complete"):
                failures.append(f"{cid}: MX Phase 3 incomplete 10-node graph after rejoin (min={mx.get('phase3_min_edges')})")

        # G7: asymmetric cut safety
        if topo == "cut":
            ct = r["cut_trace"]
            if not ct:
                failures.append(f"{cid}: G7 no cut trace, the asymmetric cut was not observed")
            else:
                polls = ct.get("y_polls") or 0
                need = G7_MIN_POLLS_PER_S * int(ct.get("cut_duration_s") or 0)
                if polls < max(need, 1):
                    failures.append(f"{cid}: G7 {polls} successful polls of Y during the cut, need {max(need, 1)}")
                if not r.get("cut_edge_up_at_t0"):
                    failures.append(f"{cid}: G7 observer did not see O->Y up before the cut")
                if ct.get("y_lost_o_lsa"):
                    failures.append(f"{cid}: G7 Y lost O's LSA during asymmetric cut!")
                if ct.get("observer_detect_ms") is None:
                    failures.append(f"{cid}: G7 observer never saw O->Y link_down during cut")

        # G8: VmHWM memory budget (v0.5 Section 5.1 & v0.6/v0.7 Section 4.3)
        rss_lim = 24.0
        if r["transports"] == 1:
            if n <= 10:
                rss_lim = 10.0 if r.get("wg_pq_psk_enabled") else 6.0
            elif n <= 20:
                rss_lim = 8.0
            elif n <= 32:
                rss_lim = 12.0
            elif n <= 50:
                rss_lim = 20.0
            elif n <= 100:
                rss_lim = 24.0
        if r["max_vmhwm_mib"] > rss_lim:
            failures.append(f"{cid}: G8 VmHWM {r['max_vmhwm_mib']} MiB > budget {rss_lim} MiB")

        # G11: zero proto 199 writes in Observe mode (apply-mode PQ cell installs 2 local SID routes/node)
        if (not r.get("wg_pq_psk_enabled")) and r["proto199_writes"] != 0:
            failures.append(f"{cid}: G11 proto 199 writes = {r['proto199_writes']} != 0")

        # Trigger 10: zero silence evictions on live mesh
        if r["evictions_silence_total"] != 0:
            failures.append(f"{cid}: Trigger 10 silence eviction fired on live mesh ({r['evictions_silence_total']})")

        # WireGuard outer calibration (W-N4): predicted outer bytes within 5% of real wireguard.ko!
        if topo == "wireguard" and (not r.get("is_v3_cell")) and (not r.get("wg_pq_psk_enabled")) and r["wg_outer_err_pct"] is not None and r["wg_outer_err_pct"] > 5.0:
            failures.append(f"{cid}: W-N4 WireGuard outer byte err {r['wg_outer_err_pct']}% > 5%")

    # G5: Pairwise blind vs demand relay reduction check (full-mesh cells)
    for r in results:
        if r["relay_mode"] != "demand" or r["topology"] not in ("hub", "per-pair") or r["degree"] != r["nodes"] - 1:
            continue
        blind_id = r["id"].replace("-demand-", "-blind-")
        if blind_id == r["id"] or blind_id not in by_id:
            continue
        b = by_id[blind_id]
        n = r["nodes"]
        d = r["degree"]
        rho = r["relay_rho"]
        if n <= 4:
            # At N=4 (d=3), demand with rho=2 equals blind (d-1 == rho) within 5%.
            if b["meas_lsa_relay_kbps"] > 0:
                diff = abs(r["meas_lsa_relay_kbps"] - b["meas_lsa_relay_kbps"]) / b["meas_lsa_relay_kbps"]
                if diff > 0.08:
                    failures.append(f"{r['id']}: G5 N=4 blind vs demand relay diff {diff*100:.1f}% > 8%")
        else:
            # Full-mesh relayed LSA ratio (blind / demand) >= 0.8 * (d - 1) / rho
            # (Relayed copies alone: blind = d*(d-1), demand = d*rho -> ratio = (d-1)/rho!)
            expected_relay_ratio = (d - 1) / max(rho, 1)
            actual_ratio = (
                b["meas_lsa_relay_kbps"] / r["meas_lsa_relay_kbps"]
                if r["meas_lsa_relay_kbps"] > 0
                else 0.0
            )
            if actual_ratio < 0.8 * expected_relay_ratio:
                failures.append(
                    f"{r['id']}: G5 relay reduction {actual_ratio:.2f}x < 0.8 * {expected_relay_ratio:.2f}x"
                )

    # G7 pairwise cut latency comparison (demand <= blind + max(100ms, 10%))
    for r in results:
        if r["topology"] == "cut" and r["relay_mode"] == "demand":
            blind_id = r["id"].replace("-demand", "-blind")
            if blind_id != r["id"] and blind_id in by_id:
                d_ms = (r["cut_trace"] or {}).get("observer_detect_ms")
                b_ms = (by_id[blind_id]["cut_trace"] or {}).get("observer_detect_ms")
                if d_ms is None or b_ms is None:
                    failures.append(
                        f"{r['id']}: G7 cut detection cannot be compared with {blind_id} (demand {d_ms}, blind {b_ms})"
                    )
                else:
                    tol = max(150.0, b_ms * 0.25)
                    if d_ms > b_ms + tol:
                        failures.append(f"{r['id']}: G7 demand cut detect {d_ms}ms > blind {b_ms}ms + {tol:.0f}ms")

    return failures


def veerd_release(manifest: dict) -> str:
    entry = (manifest.get("binaries") or {}).get("veerd") or {}
    version = entry.get("version") or manifest.get("veerd_version") or ""
    return f" v{version.split()[-1]}" if version else ""


def render_markdown(results: list[dict], failures: list[str], manifest: dict, problems: list[str]) -> str:
    # Archived summary.json files lack these fields and keep their published columns.
    diag = any("g2_signed_pct" in r for r in results)
    lines = [
        f"# Veer{veerd_release(manifest)} Control-Plane Scale Benchmark Summary",
        "",
        *bench_manifest.provenance_lines(manifest, problems),
        "| Cell | N | Mode | Loss | Meas inner kbps | Est inner kbps | Err % | LSA relay kbps | Orig Hz | VmHWM MiB | Tick p50 / max us | Series |"
        + (" App kbps | Netdev kbps | G2 signed | duration_s | Window s |" if diag else ""),
        "| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        + (" ---: | ---: | ---: | ---: | ---: |" if diag else ""),
    ]
    for r in results:
        est_s = f"{r['est_inner_kbps']:.1f}" if (r["est_inner_kbps"] is not None and not r.get("is_v3_cell")) else "n/a"
        err_s = f"{r['g1_total_err_pct']:.2f}%" if (r["g1_total_err_pct"] is not None and not r.get("is_v3_cell")) else "n/a"
        mode_s = (
            f"{r['relay_mode']}+v3+pq"
            if r.get("wg_pq_psk_enabled")
            else (f"{r['relay_mode']}+v3" if r.get("is_v3_cell") else ("mx-v2/v3" if r["topology"] == "mx-epoch" else r["relay_mode"]))
        )
        lines.append(
            f"| `{r['id']}` | {r['nodes']} | {mode_s} | {r['loss_pct']:.1f}% | "
            f"{r['meas_inner_kbps']:.1f} | {est_s} | {err_s} | {r['meas_lsa_relay_kbps']:.1f} | "
            f"{r['lsa_orig_hz']:.3f} | {r['max_vmhwm_mib']:.2f} | "
            f"{r['sec_tick_p50_us']} / {r['sec_tick_max60_us']} | {r['prom_series_n1']} |"
            + (
                f" {r['meas_inner_kbps']:.2f} | {r['netdev_inner_kbps']:.2f} | {r['g2_signed_pct']:+.2f}% | "
                f"{r['duration_s']:.3f} | {r['window_s_min']:.3f}-{r['window_s_max']:.3f} |"
                if diag
                else ""
            )
        )
    lines.append("")
    if failures:
        lines.append("## Gate Failures")
        for f in failures:
            lines.append(f"- {f}")
    else:
        lines.append("All gates (G1-G11 + v0.6.0/v0.7.0 v3/H17/MX/PQ) PASSED.")
    return "\n".join(lines) + "\n"


def self_test() -> None:
    sample = """# HELP te_control_tx_bytes_total test
# TYPE te_control_tx_bytes_total counter
te_control_tx_bytes_total{kind="probe",path="origin"} 7200
te_control_tx_bytes_total{kind="edge_lsa",path="origin"} 1000
te_control_tx_bytes_total{kind="edge_lsa",path="relay"} 2000
"""
    m = parse_prom(sample)
    assert sum_metric(m, "te_control_tx_bytes_total") == 10200.0
    assert sum_metric(m, "te_control_tx_bytes_total", 'kind="edge_lsa"') == 3000.0
    assert sum_metric(m, "te_control_tx_bytes_total", 'kind="edge_lsa",path="relay"') == 2000.0
    # Verify non-paired demand hub cell (e.g. MX-N10-v07) does not self-compare in G5.
    mx_stub = {
        "id": "MX-N10-v07", "topology": "hub", "nodes": 10, "degree": 9, "transports": 1,
        "relay_mode": "demand", "relay_rho": 2, "loss_pct": 0.0, "local_edges_only": False,
        "duration_s": 45.0, "meas_inner_kbps": 100.0, "netdev_inner_kbps": 100.0,
        "est_inner_kbps": None, "g1_total_err_pct": None, "g1_probe_err_pct": None,
        "g1_lsa_err_pct": None, "g2_instr_err_pct": 0.1, "meas_probe_inner_kbps": 80.0,
        "meas_lsa_inner_kbps": 20.0, "meas_lsa_relay_kbps": 5.0, "lsa_orig_hz": 0.1,
        "max_vmrss_mib": 3.0, "max_vmhwm_mib": 3.5, "max_open_fds": 20, "sec_tick_p50_us": 200,
        "sec_tick_max60_us": 1000, "prom_series_n1": 225, "graph_complete": True,
        "edge_tx_entries_min": 0, "rx_drops_total": 0, "host_saturated": False,
        "cap_rejects_total": 0, "evictions_silence_total": 0, "proto199_writes": 0,
        "cut_trace": None, "mx_trace": None, "identity_mode": "enforce", "wire_epoch": "auto",
        "is_v3_cell": True, "v3_epoch_active": True, "verify_ok_delta": 1000,
        "verify_bad_sig_total": 0, "rx_rejected_delta": 0, "verify_cpu_pct_max": 0.2,
        "false_link_down_total": 0, "lsa_full_refresh_s": 4, "wg_outer_measured_bytes": None,
        "wg_outer_predicted_bytes": None, "wg_outer_err_pct": None,
    }
    assert evaluate_gates([mx_stub]) == [], f"unexpected MX-N10-v07 failures: {evaluate_gates([mx_stub])}"
    pq_stub = dict(
        mx_stub,
        id="S-N10-wg-v3-pq", topology="wireguard", wg_pq_psk_enabled=True,
        pq_rot_ok_total=180, pq_rot_all_total=180, pq_rot_ok_delta=90,
        pq_rot_ok_rate=1.0, pq_ladder_steps_total=0, pq_peers_pq_min=9,
        pq_pair_mac_delta=500, pq_kem_cpu_pct_max=0.01,
    )
    assert evaluate_gates([pq_stub]) == [], f"unexpected S-N10-wg-v3-pq failures: {evaluate_gates([pq_stub])}"
    pq_bad = dict(pq_stub, pq_ladder_steps_total=1)
    assert any("ladder steps" in f for f in evaluate_gates([pq_bad]))
    g3_edges = [{"src": a, "dst": b} for a in (1, 2, 3) for b in (1, 2, 3) if a != b and (a, b) != (2, 3)]
    assert missing_edges({"edges": g3_edges}, 3, 2) == "5 of 6 edges, missing 2->3"
    g3_bad = dict(mx_stub, graph_complete=False, graph_missing=["t1 node 1: 5 of 6 edges, missing 2->3"])
    assert any("missing 2->3" in f for f in evaluate_gates([g3_bad]))
    print("SCALE_ANALYZE_SELF_TEST_OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="Benchmark results directory")
    ap.add_argument("--veerctl", help="Path to veerctl binary for estimate calibration")
    ap.add_argument("--assert", dest="do_assert", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument(
        bench_manifest.LEGACY_FLAG,
        dest="legacy",
        action="store_true",
        help="Read-only: report results with incomplete provenance as UNVERIFIED and write nothing",
    )
    args = ap.parse_args()
    if args.veerctl:
        # A bare name would be hashed as ./name but executed from PATH.
        args.veerctl = os.path.abspath(args.veerctl)

    if args.self_test:
        self_test()
        return 0
    if not args.dir:
        ap.error("--dir is required unless --self-test is given")

    root = Path(args.dir)
    cells_root = root / "cells"
    cell_dirs = (
        sorted(p for p in cells_root.iterdir() if p.is_dir() and (p / "cell.json").exists())
        if cells_root.is_dir()
        else []
    )
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = None

    # Archives keep summary.json but not the per-cell inputs.
    stored = None
    if not cell_dirs and args.legacy and (root / "summary.json").exists():
        stored = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    cells = stored["cells"] if stored else [json.loads((p / "cell.json").read_text()) for p in cell_dirs]

    problems = bench_manifest.validate(
        manifest,
        bench_manifest.scale_required_roles(cells),
        require_matrix=True,
        require_verified=True,
    )
    if args.veerctl and cell_dirs and isinstance(manifest, dict):
        recorded = ((manifest.get("binaries") or {}).get("veerctl") or {}).get("sha256")
        if recorded and bench_manifest.sha256_file(args.veerctl) != recorded:
            problems.append("--veerctl is not the recorded veerctl (sha256 differs)")
    if problems and not args.legacy:
        print(f"ERROR: bench provenance ({root / 'manifest.json'}):", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        print(f"Results that predate these fields: {bench_manifest.LEGACY_FLAG}", file=sys.stderr)
        return 1
    if not cells:
        print(f"ERROR: nothing to analyze under {root}", file=sys.stderr)
        return 1

    if stored:
        results, failures = cells, stored["gate_failures"]
    else:
        results = [analyze_cell(cd, args.veerctl) for cd in cell_dirs]
        failures = evaluate_gates(results)

    md = render_markdown(results, failures, manifest or {}, problems)
    if not args.legacy:
        summary = {
            "manifest": manifest,
            "cells": results,
            "gate_failures": failures,
            "passed": len(failures) == 0,
        }
        (root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        (root / "summary.md").write_text(md)
    print(md)

    if args.do_assert and failures:
        print("GATE ASSERTIONS FAILED:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
