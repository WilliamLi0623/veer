# SPDX-License-Identifier: MIT OR Apache-2.0
"""G2 window alignment, diagnostics columns and gate limit (python3 -m unittest discover -s bench -p 'test_*.py')."""

import importlib.util
import json
import pathlib
import sys
import tempfile
import tomllib
import unittest

sys.dont_write_bytecode = True
BENCH = pathlib.Path(__file__).resolve().parent


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, BENCH / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scale = load("scale_analyze_window_test", "scale/analyze.py")
window = load("scale_window", "scale/window.py")


class Arithmetic(unittest.TestCase):
    def test_refresh_period_matches_the_daemon_clamp(self):
        self.assertEqual(window.refresh_period_ticks({}), 4)
        self.assertEqual(window.refresh_period_ticks({"lsa_full_refresh_s": 4, "lsa_ttl_s": 6}), 3)
        self.assertEqual(window.refresh_period_ticks({"lsa_full_refresh_s": 4, "lsa_ttl_s": 1}), 1)

    def test_target_is_the_nearest_multiple_with_ties_up(self):
        for measure_s, want in ((40, 40), (45, 44), (60, 60), (135, 136), (30, 32), (1, 4)):
            self.assertEqual(window.target_ticks(measure_s, 4), want, measure_s)

    def test_closing_edge_needs_target_and_alignment(self):
        hb0 = 1_000_000
        ok = lambda ms: window.closes_window(hb0, hb0 + ms, 40, 4)
        self.assertTrue(ok(40_003))
        self.assertTrue(ok(39_900))
        self.assertTrue(ok(40_100))
        self.assertTrue(ok(43_998))
        for ms in (36_000, 39_000, 39_600, 40_150, 41_000, 43_000):
            self.assertFalse(ok(ms), ms)

    def run_wait(self, hb_at_ms, hb0, start_ms):
        """Drives wait_closing_edge over a virtual clock. hb_at_ms maps now -> published heartbeat."""
        now = [start_ms]

        def sleep(s):
            now[0] += max(1, round(s * 1000))

        return window.wait_closing_edge(
            lambda: hb_at_ms(now[0]), int, hb0, 40, 4, sleep=sleep, clock=lambda: now[0] / 1000.0
        ), now[0]

    def test_wait_catches_the_target_edge_as_it_is_published(self):
        hb0 = 100_000
        (sample, aligned), now = self.run_wait(lambda t: t // 1000 * 1000, hb0, hb0 + 37_200)
        self.assertEqual((sample, aligned), (hb0 + 40_000, True))
        self.assertLess(now - sample, 10)

    def test_wait_uses_the_next_multiple_when_the_edge_was_missed(self):
        hb0 = 100_000
        (sample, aligned), now = self.run_wait(lambda t: t // 1000 * 1000, hb0, hb0 + 40_300)
        self.assertEqual((sample, aligned), (hb0 + 44_000, True))
        self.assertLess(now - sample, 10)

    def test_wait_reports_an_unaligned_sample_when_the_daemon_stalls(self):
        hb0 = 100_000
        (sample, aligned), _ = self.run_wait(lambda t: hb0 + 39_000, hb0, hb0 + 39_500)
        self.assertEqual((sample, aligned), (hb0 + 39_000, False))

    def test_sampling_stops_before_the_earliest_target_edge(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = pathlib.Path(tmp)
            for i, hb in ((1, 500_900), (2, 500_100)):
                (raw / f"t0_n{i}.prom").write_text(f"te_heartbeat_unix_ms {hb}\n")
            got = window.sample_until_ms({"nodes": 2, "measure_s": 45}, raw)
            self.assertEqual(got, 500_100 + 44_000 - window.SAMPLE_LEAD_MS)


def cell_result(topo="hub", g2=0.0, duration_s=40.0, **extra):
    stub = {
        "id": "X", "topology": topo, "nodes": 4, "degree": 3, "transports": 1, "relay_mode": "blind",
        "relay_rho": 2, "loss_pct": 0.5, "duration_s": duration_s, "meas_inner_kbps": 101.6,
        "netdev_inner_kbps": 100.0, "est_inner_kbps": None, "g1_total_err_pct": None,
        "g1_probe_err_pct": None, "g1_lsa_err_pct": None, "g2_instr_err_pct": g2,
        "meas_lsa_relay_kbps": 3.0, "lsa_orig_hz": 0.25, "max_vmhwm_mib": 3.0,
        "sec_tick_p50_us": 100, "sec_tick_max60_us": 200, "prom_series_n1": 1, "graph_complete": True,
        "edge_tx_entries_min": 0, "rx_drops_total": 0, "cap_rejects_total": 0,
        "evictions_silence_total": 0, "proto199_writes": 0, "cut_trace": None, "mx_trace": None,
    }
    stub.update(extra)
    return stub


def g2_failures(result):
    return [f for f in scale.evaluate_gates([result]) if "G2" in f]


class GateLimit(unittest.TestCase):
    def test_one_steady_state_limit_whatever_the_duration(self):
        for duration_s in (38.0, 42.0, 60.0):
            self.assertEqual(g2_failures(cell_result(g2=1.5, duration_s=duration_s)), [])
            self.assertEqual(len(g2_failures(cell_result(g2=1.51, duration_s=duration_s))), 1)

    def test_cut_cells_keep_the_one_tick_lag_allowance(self):
        self.assertEqual(g2_failures(cell_result("cut", g2=6.8, duration_s=29.0)), [])
        self.assertEqual(len(g2_failures(cell_result("cut", g2=7.0, duration_s=29.0))), 1)

    def test_failure_message_is_self_contained(self):
        msg = g2_failures(cell_result(g2=1.6, duration_s=41.237, g2_signed_pct=1.6))[0]
        for part in ("app 101.60 kbps", "netdev 100.00 kbps", "signed +1.60%", "duration_s 41.237"):
            self.assertIn(part, msg)


def cut_result(cid="C-N10-demand", mode="demand", polls=180, detect=600, up=True, **extra):
    trace = {"cut_duration_s": 20, "y_polls": polls, "y_lost_o_lsa": False, "observer_detect_ms": detect}
    return cell_result("cut", duration_s=29.0, id=cid, relay_mode=mode, nodes=10, degree=9,
                       cut_trace=trace, cut_edge_up_at_t0=up, **extra)


def g7_failures(*results):
    return [f for f in scale.evaluate_gates(list(results)) if "G7" in f]


class CutGate(unittest.TestCase):
    def test_a_good_pair_passes(self):
        self.assertEqual(g7_failures(cut_result("C-N10-blind", "blind"), cut_result()), [])

    def test_a_cut_cell_without_a_trace_fails(self):
        for trace in (None, {}):
            msg = g7_failures(cell_result("cut", cut_trace=trace))
            self.assertTrue(msg and "no cut trace" in msg[0], msg)

    def test_an_edge_that_was_never_up_is_no_detection(self):
        self.assertIn("before the cut", g7_failures(cut_result(up=False, detect=0))[0])

    def test_too_few_successful_polls_fail(self):
        self.assertEqual(g7_failures(cut_result(polls=100)), [])
        for polls in (99, 0):
            self.assertIn("successful polls", g7_failures(cut_result(polls=polls))[0])
        no_count = cut_result()
        del no_count["cut_trace"]["y_polls"]
        self.assertEqual(len(g7_failures(no_count)), 1)

    def test_a_pair_that_cannot_be_compared_fails(self):
        blind = cut_result("C-N10-blind", "blind")
        for bad in (dict(blind, cut_trace=None), cut_result("C-N10-blind", "blind", detect=None)):
            msg = g7_failures(bad, cut_result())
            self.assertTrue(any("cannot be compared" in f for f in msg), msg)


class WindowGate(unittest.TestCase):
    def test_tolerance(self):
        for s in (40.0, 40.002, 39.998, 40.09):
            self.assertTrue(scale.window_is_aligned([s], 4), s)
        for s in (40.11, 39.6, 40.49, 41.0, 42.0):
            self.assertFalse(scale.window_is_aligned([40.0, s], 4), s)

    def test_no_window_is_not_aligned(self):
        self.assertFalse(scale.window_is_aligned([], 4))
        self.assertFalse(scale.window_is_aligned([0.001], 4))

    def test_an_unaligned_steady_window_fails(self):
        def failures(r):
            return [f for f in scale.evaluate_gates([r]) if "window" in f and "G2 window" in f]

        off = dict(window_aligned=False, window_s_min=40.0, window_s_max=40.4)
        self.assertEqual(len(failures(cell_result(**off))), 1)
        self.assertEqual(len(failures(cell_result("wireguard", wg_outer_err_pct=0.1, **off))), 1)
        self.assertEqual(failures(cell_result(window_aligned=True)), [])
        self.assertEqual(failures(cell_result("cut", window_aligned=None)), [])


class Columns(unittest.TestCase):
    def test_summary_table_shows_the_g2_inputs(self):
        r = cell_result(g2=1.6, duration_s=41.237, g2_signed_pct=-1.6, window_s_min=40.001,
                        window_s_max=40.003, window_aligned=True)
        md = scale.render_markdown([r], [], {}, [])
        header = next(ln for ln in md.splitlines() if ln.startswith("| Cell "))
        row = next(ln for ln in md.splitlines() if ln.startswith("| `X`"))
        for col in ("App kbps", "Netdev kbps", "G2 signed", "duration_s", "Window s"):
            self.assertIn(col, header)
        for value in ("101.60", "100.00", "-1.60%", "41.237", "40.001-40.003"):
            self.assertIn(value, row)
        self.assertEqual(header.count("|"), row.count("|"))

    def test_archived_results_keep_their_published_columns(self):
        md = scale.render_markdown([cell_result()], [], {}, [])
        self.assertNotIn("G2 signed", md)

    def test_analyze_cell_records_signed_error_and_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            cdir = pathlib.Path(tmp)
            (cdir / "raw").mkdir()
            cell = {"id": "X", "topology": "hub", "nodes": 2, "relay_mode": "blind"}
            (cdir / "cell.json").write_text(json.dumps(cell))
            (cdir / "timing.json").write_text(json.dumps({"duration_s": 41.2375, "proto199_writes": 0}))
            net = ["phase,node,tx_bytes,tx_packets,rx_bytes,rx_packets,outer_tx_bytes,outer_tx_packets"]
            for i in (1, 2):
                net += [f"t0,{i},0,0,0,0,0,0", f"t1,{i},501400,100,0,0,0,0"]
                for phase, hb, tx, pkts in (("t0", 1000, 0, 0), ("t1", 41000, 492000, 100)):
                    (cdir / "raw" / f"{phase}_n{i}.prom").write_text(
                        f"te_heartbeat_unix_ms {hb}\n"
                        f'te_control_tx_bytes_total{{kind="probe",path="origin"}} {tx}\n'
                        f'te_control_tx_packets_total{{kind="probe",path="origin"}} {pkts}\n'
                    )
                    (cdir / "raw" / f"{phase}_n{i}.graph.json").write_text('{"edges": []}')
            (cdir / "netdev.csv").write_text("\n".join(net) + "\n")
            (cdir / "rss.csv").write_text("elapsed_s,node,vmrss_kib,vmhwm_kib,open_fds,sec_tick_total_us,sec_tick_max60_us\n")
            r = scale.analyze_cell(cdir, None)
        # app = 492000 + 28*100 = 494800 B, netdev = 501400 - 14*100 = 500000 B
        self.assertEqual(r["g2_signed_pct"], -1.04)
        self.assertEqual(r["g2_instr_err_pct"], 1.04)
        self.assertAlmostEqual(r["duration_s"], 41.2375, delta=0.0006)
        self.assertEqual((r["window_s_min"], r["window_s_max"], r["window_aligned"]), (40.0, 40.0, True))


class CiCellsAvoidTheMtuRound(unittest.TestCase):
    def test_no_mtu_round_in_or_near_any_ci_window(self):
        data = tomllib.loads((BENCH / "scale" / "matrix.toml").read_text(encoding="utf-8"))
        ci = [dict(data["defaults"], **c) for c in data["cells"] if {"ci-smoke", "612-smoke"} & set(c["suite"])]
        self.assertEqual(len(ci), 6)
        for c in ci:
            # Latest window end with a missed edge and a slow start stays far below the first round.
            self.assertGreaterEqual(c["mtu_interval_s"], 300, c["id"])


if __name__ == "__main__":
    unittest.main()
