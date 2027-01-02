#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""kernel-t2.yml's filter and gate, and cargo-test-named.sh."""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import t2_gate  # noqa: E402

OK, SKIP, BAD = ["success"] * 3, ["skipped"] * 3, ["success", "failure", "success"]


class Paths(unittest.TestCase):
    def test_documentation_site_and_packaging_text_skip(self):
        for files in (
            ["README.md", "docs/assets/veer-banner.svg", "site/locales/en.js"],
            ["LICENSE-MIT", "packaging/aur/PKGBUILD", "packaging/nfpm.yaml", "bench/stage0/README.md"],
        ):
            self.assertFalse(t2_gate.run_needed(files), files)

    def test_everything_else_runs(self):
        for f in (
            "crates/veerd/src/main.rs", "Cargo.lock", ".cargo/config.toml", "packaging/keys/veer-release.asc",
            "packaging/scripts/install.sh", "scripts/test-recovery-netns.sh", "config/veerd.example.toml",
            ".github/workflows/kernel-t2.yml", ".github/workflows/ci.yml", "a-new-directory/file",
        ):
            self.assertTrue(t2_gate.run_needed(["README.md", f]), f)
        self.assertTrue(t2_gate.run_needed([]))

    def test_no_script_the_suites_run_is_skipped(self):
        seen, todo = set(), [ROOT / ".github/workflows/kernel-t2.yml"]
        while todo:
            text = todo.pop().read_text(encoding="utf-8")
            code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
            for ref in re.findall(r"(?<![A-Za-z0-9_-])(?:scripts|demo|bench)/[A-Za-z0-9_./-]+\.(?:sh|py)", code):
                if ref not in seen and (ROOT / ref).is_file():
                    seen.add(ref)
                    todo.append(ROOT / ref)
        # One named with ./ in the workflow, one only another script names.
        self.assertIn("scripts/test-recovery-netns.sh", seen)
        self.assertIn("scripts/ebpf/attach-ebpf.sh", seen)
        for ref in sorted(seen):
            self.assertTrue(t2_gate.run_needed([ref]), ref)


class Gate(unittest.TestCase):
    def check(self, want, event="pull_request", changes="success", run="true", suites=OK):
        got, message = t2_gate.gate(event, changes, run, suites)
        self.assertEqual(got, want, message)
        return message

    def test_run(self):
        for event in ("pull_request", "push", "schedule", "workflow_dispatch"):
            self.check(True, event=event)
            self.check(False, event=event, suites=BAD)
            self.check(False, event=event, suites=SKIP)
        for r in ("cancelled", "skipped", ""):
            self.check(False, suites=["success", "success", r])

    def test_pass_through_is_for_pull_requests_only(self):
        self.assertIn("NO KERNEL SUITE RAN", self.check(True, run="false", suites=SKIP))
        for event in ("push", "schedule", "workflow_dispatch", ""):
            self.check(False, event=event, run="false", suites=SKIP)
        self.check(False, run="false", suites=OK)
        self.check(False, run="false", suites=["skipped", "cancelled", "skipped"])

    def test_the_changes_job(self):
        for changes in ("failure", "cancelled", "skipped", ""):
            self.check(False, changes=changes)
            self.check(False, changes=changes, run="false", suites=SKIP)
        self.check(False, run="", suites=SKIP)

    def test_command_line(self):
        def call(args, data=b"", **env):
            return subprocess.run([sys.executable, str(HERE / "t2_gate.py"), *args], input=data,
                                  capture_output=True, env={**os.environ, **env})

        self.assertEqual(call(["paths"], b"docs/a.md\0site/b.js\0").stdout.strip(), b"run=false")
        self.assertEqual(call(["paths"], b"docs/a.md\0crates/x.rs\0").stdout.strip(), b"run=true")
        env = dict(EVENT_NAME="push", CHANGES_RESULT="success", RUN="false",
                   HOSTED_RESULT="skipped", SCALE_RESULT="skipped", LTS_RESULT="skipped")
        self.assertEqual(call(["gate"], **env).returncode, 1)
        self.assertEqual(call(["gate"], **{**env, "EVENT_NAME": "pull_request"}).returncode, 0)


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "needs a POSIX bash")
class NamedFilter(unittest.TestCase):
    def run_with(self, output: str, status: int = 0) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            cargo = pathlib.Path(tmp) / "cargo"
            cargo.write_text(f"#!/bin/sh\ncat <<'OUT'\n{output}\nOUT\nexit {status}\n")
            cargo.chmod(0o755)
            return subprocess.run(["bash", str(HERE / "cargo-test-named.sh"), "name"],
                                  env={**os.environ, "CARGO": str(cargo)}, capture_output=True).returncode

    def test_a_filter_that_matches_nothing_fails(self):
        line = "test result: ok. {} passed; 0 failed; {} ignored; 0 measured; 9 filtered out; finished in 0.00s"
        self.assertEqual(self.run_with(line.format(1, 0)), 0)
        self.assertEqual(self.run_with(line.format(0, 0) + "\n" + line.format(2, 0)), 0)
        self.assertNotEqual(self.run_with(line.format(0, 0)), 0)
        self.assertNotEqual(self.run_with(line.format(0, 1)), 0)
        self.assertNotEqual(self.run_with("Finished, no test output"), 0)
        self.assertEqual(self.run_with(line.format(1, 0), status=101), 101)


if __name__ == "__main__":
    unittest.main()
