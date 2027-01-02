#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for release_evidence.py, run against the workflow files of this checkout."""

import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import release_evidence as ev  # noqa: E402

WORKFLOWS = os.path.join(HERE, "..", "..", ".github", "workflows")


def read(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as fh:
        return fh.read()


def run(name, run_id, conclusion="success", status="completed", app="github-actions"):
    return {"id": run_id, "name": name, "status": status, "conclusion": conclusion,
            "app": {"slug": app}}


def page(runs, total=None):
    return json.dumps({"total_count": len(runs) if total is None else total, "check_runs": runs})


class Names(unittest.TestCase):
    def test_real_jobs_behind_the_aggregates_are_required(self):
        names = ev.required_names(WORKFLOWS)
        for name in ("Rust Test & Clippy", "Static Musl (x86_64)", "Static Musl (aarch64)"):
            self.assertIn(name, names)

    def test_every_t2_matrix_entry_is_required(self):
        jobs = ev.parse_jobs(read("kernel-t2.yml"))
        matrix_jobs = {k: j for k, j in jobs.items() if j["matrix"]}
        self.assertEqual(set(matrix_jobs),
                         {"t2-hosted-latest", "t2-scale-smoke", "t2-virtme-612-lts"})
        names = ev.required_names(WORKFLOWS)
        for job_id, job in matrix_jobs.items():
            (values,) = job["matrix"].values()
            expanded = ev.expand(job_id, job)
            self.assertEqual(len(expanded), len(values))
            self.assertTrue(set(expanded) <= set(names), job_id)
        self.assertIn("T2 Real Kernel (Hosted Latest, l2-eline)", names)
        self.assertIn("T2 Scale Smoke (Hosted Latest, S-N4-*)", names)

    def test_every_required_name_is_a_job_of_a_workflow(self):
        jobs = {j["name"] for f in ("ci.yml", "kernel-t2.yml")
                for j in ev.parse_jobs(read(f)).values()}
        self.assertEqual([n for n in ev.REQUIRED if n not in jobs], [])

    def test_t1_compiles_what_ebpf_bytecode_may_skip(self):
        # The release relies on this when "eBPF Bytecode" passed without building.
        text = read("ci.yml")
        t1 = text[text.index("\n  kernel-t1:"):len(text)]
        t1 = re.split(r"\n  [\w-]+:\n", t1[1:])[0]
        for command in ("make -C ebpf\n", "make -C ebpf experimental\n", "make -C ebpf test-objs\n"):
            self.assertIn(command, t1)

    def test_matrix_forms_that_cannot_be_read_fail(self):
        workflow = (
            "jobs:\n"
            "  a:\n    name: A (${{ matrix.s }})\n    strategy:\n      matrix:\n"
            "        s:\n          - x\n"
            "  g:\n    name: Gate\n    needs: [a]\n"
        )
        with self.assertRaises(ev.EvidenceError):
            ev.behind_aggregate(workflow, "Gate")
        with self.assertRaises(ev.EvidenceError):
            ev.behind_aggregate(workflow, "No such job")
        inline = workflow.replace("s:\n          - x\n", "s: [x]\n")
        self.assertEqual(ev.behind_aggregate(inline, "Gate"), ["A (x)"])
        for more in ("include:\n          - s: y", "exclude:\n          - s: x", "other: [1, 2]"):
            with self.assertRaisesRegex(ev.EvidenceError, "not in its name"):
                ev.behind_aggregate(inline.replace("s: [x]\n", f"s: [x]\n        {more}\n"), "Gate")

    def test_block_needs_and_two_matrix_keys(self):
        workflow = (
            "jobs:\n"
            "  a:\n    name: A (${{ matrix.s }}, ${{ matrix.k }})\n    strategy:\n      matrix:\n"
            "        s: [x, y]  # note\n        k: ['1']\n    steps: []\n"
            "  g:\n    name: Gate\n    needs:\n      - a\n    runs-on: ubuntu-latest\n"
        )
        self.assertEqual(ev.behind_aggregate(workflow, "Gate"), ["A (x, 1)", "A (y, 1)"])


class Decision(unittest.TestCase):
    def test_newest_run_decides(self):
        self.assertEqual(ev.failures([run("a", 1, "failure"), run("a", 2)], ["a"]), [])
        for newer in (run("a", 2, "failure"), run("a", 2, "skipped"), run("a", 2, "cancelled"),
                      run("a", 2, None, "in_progress")):
            self.assertEqual(len(ev.failures([newer, run("a", 1)], ["a"])), 1, newer)

    def test_missing_and_foreign_runs(self):
        self.assertEqual(ev.failures([], ["a"]), ["a: no check run"])
        self.assertEqual(ev.failures([run("a", 1, app="other")], ["a"]), ["a: no check run"])

    def test_aggregates_do_not_count_by_themselves(self):
        names = ev.required_names(WORKFLOWS)
        only_aggregates = [run(n, i) for i, n in enumerate(ev.REQUIRED)]
        missing = ev.failures(only_aggregates, names)
        self.assertEqual(len(missing), len(names) - len(ev.REQUIRED))

    def test_pages_are_concatenated_and_truncation_fails(self):
        text = page([run("a", 1)], total=2) + "\n" + page([run("b", 2)], total=2)
        self.assertEqual([r["name"] for r in ev.load_check_runs(text)], ["a", "b"])
        with self.assertRaises(ev.EvidenceError):
            ev.load_check_runs(page([run("a", 1)], total=2))
        with self.assertRaises(ev.EvidenceError):
            ev.load_check_runs('{"message": "Not Found"}')
        with self.assertRaises(ev.EvidenceError):
            ev.load_check_runs("")

    def test_a_run_repeated_on_the_next_page_is_counted_once(self):
        shifted = page([run("a", 2), run("b", 1)], total=3) + page([run("b", 1)], total=3)
        with self.assertRaises(ev.EvidenceError):
            ev.load_check_runs(shifted)

    def test_exit_status(self):
        names = ev.required_names(WORKFLOWS)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "runs.json")
            for runs, expected in (([run(n, i) for i, n in enumerate(names)], 0), ([], 1)):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(page(runs))
                self.assertEqual(ev.main([path, "--workflows", WORKFLOWS]), expected)


if __name__ == "__main__":
    unittest.main()
