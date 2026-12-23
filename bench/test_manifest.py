# SPDX-License-Identifier: MIT OR Apache-2.0
"""python3 -m unittest discover -s bench -p 'test_*.py'"""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
BENCH = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))
import manifest  # noqa: E402


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, BENCH / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scale = load("scale_analyze", "scale/analyze.py")
ab = load("ab_analyze", "ab/analyze.py")

COMMIT = "a" * 40
SHA = "b" * 64


def good(*roles):
    versions = {
        "veerd": "veerd 0.8.0",
        "veerctl": "veerctl 0.8.0",
        "veerd_v05": "veerd 0.5.0",
        "veerd_v06": "veerd 0.6.0",
        "veer_ab_probe": "veer-ab-probe 0.8.0",
        "babeld": "babeld-1.13.1",
    }
    return {
        "schema_version": 2,
        "git_commit": COMMIT,
        "git_dirty": False,
        "git_commit_source": "git",
        "matrix_sha256": SHA,
        "binaries_verified": True,
        "binaries": {r: {"sha256": SHA, "version": versions[r]} for r in roles},
    }


def run_main(module, argv):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", ["analyze.py", *argv]):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = module.main() or 0
            except SystemExit as e:
                code = e.code
    return code, out.getvalue(), err.getvalue()


class Validate(unittest.TestCase):
    ROLES = ("veerd", "veerctl")

    def problems(self, m, roles=ROLES):
        return manifest.validate(m, roles, require_matrix=True)

    def test_complete_manifest_passes(self):
        self.assertEqual(self.problems(good(*self.ROLES)), [])

    def test_missing_unknown_or_short_commit_fails(self):
        for commit in (None, "unknown", "753745a"):
            m = dict(good(*self.ROLES), git_commit=commit)
            self.assertTrue(any("git_commit" in p for p in self.problems(m)), commit)

    def test_missing_hash_version_or_matrix_fails(self):
        for role in self.ROLES:
            for key in ("sha256", "version"):
                m = good(*self.ROLES)
                del m["binaries"][role][key]
                self.assertTrue(any(role in p for p in self.problems(m)), (role, key))
        m = good(*self.ROLES)
        del m["matrix_sha256"]
        self.assertEqual(self.problems(m), ["missing matrix_sha256"])

    def test_extra_recorded_binary_is_checked_too(self):
        m = good("veerd", "veerctl", "babeld")
        del m["binaries"]["babeld"]["sha256"]
        self.assertEqual(self.problems(m), ["babeld: missing sha256"])

    def test_epoch_cells_require_the_old_binaries(self):
        self.assertIn("veerd_v05", manifest.scale_required_roles([{"v05_nodes": 5}]))
        self.assertIn("veerd_v06", manifest.scale_required_roles([{"v06_nodes": 5}]))
        roles = manifest.scale_required_roles([{"topology": "hub"}])
        self.assertEqual(roles, ["veerd", "veerctl"])
        self.assertEqual(
            self.problems(good("veerd", "veerctl"), ["veerd_v05"]), ["veerd_v05: not recorded"]
        )

    def test_wrong_series_and_mismatched_candidates_fail(self):
        m = good("veerd", "veerctl", "veerd_v06")
        m["binaries"]["veerd_v06"]["version"] = "veerd 0.8.0"
        self.assertTrue(any("veerd_v06" in p for p in self.problems(m)))
        m = good("veerd", "veerctl")
        m["binaries"]["veerctl"]["version"] = "veerctl 0.7.0"
        self.assertTrue(any("differ" in p for p in self.problems(m)))

    def test_ab_requires_babeld_only_when_compared(self):
        self.assertNotIn("babeld", manifest.ab_required_roles(["static", "veer"]))
        self.assertIn("babeld", manifest.ab_required_roles(["babel-rtt-default"]))


class Capture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()

    def git(self, *args):
        cmd = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@t.test",
               "-c", "commit.gpgsign=false", *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("init", "-q")
        (self.repo / "f").write_text("1")
        self.git("add", "f")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def test_git_head_dirty_and_override(self):
        head = self.commit()
        (self.repo / "untracked").write_text("x")
        self.assertEqual(
            manifest.git_info(self.repo),
            {"git_commit": head, "git_dirty": False, "git_commit_source": "git"},
        )
        (self.repo / "f").write_text("2")
        self.assertTrue(manifest.git_info(self.repo, head)["git_dirty"])
        with self.assertRaisesRegex(manifest.ProvenanceError, "disagrees"):
            manifest.git_info(self.repo, COMMIT)

    def test_tree_without_git_needs_override(self):
        self.commit()
        copied = self.repo / "rsynced"  # inside an unrelated repository
        copied.mkdir()
        with self.assertRaisesRegex(manifest.ProvenanceError, "no git commit"):
            manifest.git_info(copied)
        with self.assertRaisesRegex(manifest.ProvenanceError, "40"):
            manifest.git_info(copied, "753745a")
        self.assertEqual(manifest.git_info(copied, COMMIT)["git_commit_source"], "override")

    def test_capture_verify_cycle(self):
        self.commit()
        paths = {}
        for role in ("veerd", "veerctl"):
            paths[role] = self.tmp / role
            paths[role].write_bytes(role.encode())

        def version(path, _arg):
            return 0, f"{pathlib.Path(path).name} 0.8.0"

        with mock.patch.object(manifest, "read_version_output", version):
            with self.assertRaisesRegex(manifest.ProvenanceError, "--veerd-v05"):
                manifest.capture(self.repo, paths, ["veerd", "veerctl", "veerd_v05"])
            record = manifest.capture(self.repo, paths, ["veerd", "veerctl"])
        self.assertNotIn(str(self.tmp), json.dumps(record))
        self.assertEqual(manifest.verify(record, paths), [])
        self.assertEqual(len(manifest.verify(record, {"veerd": paths["veerd"]})), 1)
        paths["veerd"].write_bytes(b"rebuilt")
        self.assertEqual(manifest.verify(record, paths), ["veerd: sha256 changed during the run"])

    def test_bad_version_output_fails(self):
        binary = self.tmp / "veerd"
        binary.write_bytes(b"x")
        for result in ((1, "veerd 0.8.0"), (0, ""), (0, "something else")):
            with mock.patch.object(manifest, "read_version_output", return_value=result):
                with self.assertRaises(manifest.ProvenanceError):
                    manifest.binary_entry("veerd", binary)
        with self.assertRaises(manifest.ProvenanceError):
            manifest.binary_entry("veerd", self.tmp / "absent")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class BareBinaryNames(unittest.TestCase):
    """A bare name passes `-x` as ./name but would execute from PATH."""

    def run_function(self, script, name, body):
        text = (BENCH.parent / script).read_text(encoding="utf-8")
        found = re.search(rf"^{name}\(\) \{{\n.*?^\}}$", text, re.M | re.S)
        self.assertIsNotNone(found, f"{script}: no {name}()")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for rel in ("veerd", "installed/veerd"):
            (root / rel).parent.mkdir(exist_ok=True)
            (root / rel).write_bytes(f"#!/bin/sh\necho {rel}\n".encode())
            (root / rel).chmod(0o755)
        program = f'set -euo pipefail\nPATH="$PWD/installed:$PATH"\n{found[0]}\n{body}\n'
        proc = subprocess.run(
            [shutil.which("bash"), "-c", program], cwd=root, capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_ab_find_bin(self):
        out = self.run_function(
            "bench/ab/run.sh", "find_bin", 'REPO_ROOT=/nonexistent\nbin="$(find_bin veerd veerd)"\n"$bin"'
        )
        self.assertEqual(out, "veerd")

    def test_scale_binaries(self):
        body = (
            'VEERD_BIN=veerd VEERCTL_BIN=veerd VEERD_V05_BIN=veerd VEERD_V06_BIN=""\n'
            'canonicalize_bins\n"$VEERD_BIN"\n"$VEERCTL_BIN"\n"$VEERD_V05_BIN"\n'
            'echo "[$VEERD_V06_BIN]"'
        )
        out = self.run_function("scripts/bench-control-plane-scale.sh", "canonicalize_bins", body)
        self.assertEqual(out.split(), ["veerd", "veerd", "veerd", "[]"])
        script = (BENCH.parent / "scripts/bench-control-plane-scale.sh").read_text(encoding="utf-8")
        self.assertRegex(script, r"(?m)^canonicalize_bins$")


class Analyzers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)

    def ab_dir(self, record, system="static"):
        trial = self.root / "trials" / "001"
        trial.mkdir(parents=True)
        meta = {"cell_id": "F0", "system": system, "fault_start_ns": 0, "fault_end_ns": 100}
        (trial / "trial.json").write_text(json.dumps(meta))
        for d in ("ab", "ba"):
            (trial / f"sent_{d}.csv").write_text("seq,tx_ns\n1,10\n")
            (trial / f"recv_{d}.csv").write_text("seq,tx_ns,rx_ns,owd_ms\n1,10,20,1.0\n")
        if record is not None:
            (self.root / "manifest.json").write_text(json.dumps(record))

    def test_ab_complete_manifest_is_analyzed(self):
        self.ab_dir(good("veerd", "veerctl", "veer_ab_probe"))
        code, out, err = run_main(ab, ["--dir", str(self.root)])
        self.assertEqual(code, 0, err)
        self.assertIn(SHA, out)
        self.assertNotIn("UNVERIFIED", out)
        self.assertTrue((self.root / "summary.json").exists())

    def test_ab_incomplete_manifest_fails_and_legacy_is_read_only(self):
        self.ab_dir(good("veerd", "veerctl", "veer_ab_probe"), system="babel-rtt-default")
        code, _, err = run_main(ab, ["--dir", str(self.root)])
        self.assertNotEqual(code, 0)
        self.assertIn("babeld: not recorded", err)
        self.assertIn(manifest.LEGACY_FLAG, err)
        code, out, err = run_main(ab, ["--dir", str(self.root), manifest.LEGACY_FLAG])
        self.assertEqual(code, 0, err)
        self.assertIn("UNVERIFIED", out)
        self.assertFalse((self.root / "summary.json").exists())

    def test_unverified_run_is_rejected(self):
        record = good("veerd", "veerctl", "veer_ab_probe")
        del record["binaries_verified"]  # aborted run, or a failed post-run verify
        self.ab_dir(record)
        code, _, err = run_main(ab, ["--dir", str(self.root)])
        self.assertNotEqual(code, 0)
        self.assertIn("not verified after the run", err)
        self.assertFalse((self.root / "summary.json").exists())
        cell = self.root / "cells" / "S"
        cell.mkdir(parents=True)
        (cell / "cell.json").write_text(json.dumps({"id": "S"}))
        code, _, err = run_main(scale, ["--dir", str(self.root)])
        self.assertNotEqual(code, 0)
        self.assertIn("not verified after the run", err)

    def test_verify_marks_the_manifest_only_on_success(self):
        binary = self.root / "veerd"
        binary.write_bytes(b"x")
        record = good("veerd")
        del record["binaries_verified"]
        record["binaries"]["veerd"]["sha256"] = manifest.sha256_file(binary)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(record))
        argv = ["verify", "--manifest", str(path), "--binary", f"veerd={binary}"]
        self.assertEqual(manifest.main(argv), 0)
        self.assertIs(json.loads(path.read_text())["binaries_verified"], True)
        binary.write_bytes(b"rebuilt")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(manifest.main(argv), 1)
        self.assertNotIn("binaries_verified", json.loads(path.read_text()))

    def test_scale_runs_the_veerctl_it_hashed(self):
        cell = self.root / "cells" / "S"
        cell.mkdir(parents=True)
        (cell / "cell.json").write_text(json.dumps({"id": "S"}))
        (self.root / "veerctl").write_bytes(b"local")
        record = good("veerd", "veerctl")
        record["binaries"]["veerctl"]["sha256"] = manifest.sha256_file(self.root / "veerctl")
        (self.root / "manifest.json").write_text(json.dumps(record))
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.root)
        with mock.patch.object(scale, "analyze_cell", side_effect=RuntimeError("stop")) as cell_fn:
            with self.assertRaisesRegex(RuntimeError, "stop"):
                run_main(scale, ["--dir", str(self.root), "--veerctl", "veerctl"])
        self.assertTrue(os.path.isabs(cell_fn.call_args.args[1]))

    def test_scale_without_manifest_fails(self):
        cell = self.root / "cells" / "S"
        cell.mkdir(parents=True)
        (cell / "cell.json").write_text(json.dumps({"id": "S"}))
        code, _, err = run_main(scale, ["--dir", str(self.root)])
        self.assertNotEqual(code, 0)
        self.assertIn("provenance", err)
        self.assertFalse((self.root / "summary.json").exists())

    def test_scale_rejects_a_different_estimator(self):
        cell = self.root / "cells" / "S"
        cell.mkdir(parents=True)
        (cell / "cell.json").write_text(json.dumps({"id": "S"}))
        (self.root / "manifest.json").write_text(json.dumps(good("veerd", "veerctl")))
        other = self.root / "veerctl"
        other.write_bytes(b"other")
        code, _, err = run_main(scale, ["--dir", str(self.root), "--veerctl", str(other)])
        self.assertNotEqual(code, 0)
        self.assertIn("--veerctl", err)

    def test_archived_scale_results_stay_reproducible(self):
        archives = sorted((BENCH / "scale" / "results").glob("*/*"))
        self.assertTrue(archives)
        for archive in archives:
            with self.subTest(archive=archive.parent.name):
                before = {p: p.stat().st_mtime_ns for p in archive.rglob("*")}
                code, _, err = run_main(scale, ["--dir", str(archive)])
                self.assertNotEqual(code, 0)
                self.assertIn(manifest.LEGACY_FLAG, err)
                code, out, err = run_main(scale, ["--dir", str(archive), manifest.LEGACY_FLAG])
                self.assertEqual(code, 0, err)
                self.assertIn("UNVERIFIED", out)
                published = (archive / "summary.md").read_text(encoding="utf-8")
                rows = [ln for ln in published.splitlines() if ln.startswith("| `")]
                self.assertTrue(rows)
                self.assertEqual([ln for ln in out.splitlines() if ln.startswith("| `")], rows)
                self.assertEqual({p: p.stat().st_mtime_ns for p in archive.rglob("*")}, before)

    def test_built_in_self_tests(self):
        with contextlib.redirect_stdout(io.StringIO()):
            scale.self_test()
            ab.run_self_test()


if __name__ == "__main__":
    unittest.main()
