#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Provenance shared by the bench harnesses (stdlib only).

`capture` records the source commit plus a SHA-256 and version string per binary, `verify` re-hashes
them after a run and marks the manifest, and the analyzers call `validate`, which requires that mark.
It shows which bytes ran and which source tree
the harness ran from, not that the bytes were built from that commit. No filesystem paths are stored.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SCHEMA_VERSION = 2
LEGACY_FLAG = "--legacy-unverified"

COMMIT_RE = re.compile(r"[0-9a-f]{40}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")

# role -> (version argument, pattern of the version output)
VERSIONED = {
    "veerd": ("--version", r"veerd \d+\.\d+\.\d+\S*"),
    "veerctl": ("--version", r"veerctl \d+\.\d+\.\d+\S*"),
    "veerd_v05": ("--version", r"veerd 0\.5\.\d+\S*"),
    "veerd_v06": ("--version", r"veerd 0\.6\.\d+\S*"),
    "veer_ab_probe": ("--version", r"veer-ab-probe \d+\.\d+\.\d+\S*"),
    "babeld": ("-V", r"\D*\d+\.\d+.*"),
    "bpftool": ("version", r"bpftool v?\d+\.\d+[\s\S]*"),
}
# Not executables: a hash is all they can be identified by.
HASH_ONLY = {"te_l2_pw_obj"}


class ProvenanceError(Exception):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_version_output(path, arg):
    """Returns (exit code, output). babeld prints its version on stderr."""
    # abspath: a bare name would execute a PATH hit instead of the file that was hashed.
    proc = subprocess.run(
        [os.path.abspath(path), arg], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30
    )
    return proc.returncode, proc.stdout.strip()


def _version_ok(role, version):
    return isinstance(version, str) and re.fullmatch(VERSIONED[role][1], version) is not None


def binary_entry(role, path):
    if role not in VERSIONED and role not in HASH_ONLY:
        raise ProvenanceError(f"unknown binary role {role!r}")
    try:
        entry = {"sha256": sha256_file(path)}
        if role in HASH_ONLY:
            return entry
        code, out = read_version_output(path, VERSIONED[role][0])
    except (OSError, subprocess.SubprocessError) as e:
        raise ProvenanceError(f"{role}: cannot identify binary: {e}") from e
    # babeld's exit status for -V is not relied on.
    if (code != 0 and role != "babeld") or not _version_ok(role, out):
        raise ProvenanceError(f"{role}: unexpected version output (rc={code}): {out[:200]!r}")
    entry["version"] = out
    return entry


def _git(root, *args):
    # safe.directory: the harnesses run as root over a checkout owned by another user.
    cmd = ["git", "--no-optional-locks", "-c", f"safe.directory={root}", "-C", root, *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def git_info(repo_root, override=None):
    root = os.path.realpath(repo_root).replace(os.sep, "/")
    if override and not COMMIT_RE.fullmatch(override):
        raise ProvenanceError(f"--git-commit must be 40 lowercase hex digits, got {override!r}")
    head = None
    top = _git(root, "rev-parse", "--show-toplevel")
    # A tree copied without .git may sit inside an unrelated repository.
    if top is not None and os.path.samefile(top, root):
        head = _git(root, "rev-parse", "HEAD")
    if head is not None and COMMIT_RE.fullmatch(head):
        if override and override != head:
            raise ProvenanceError(f"--git-commit {override} disagrees with HEAD {head}")
        # Untracked files are ignored: CI writes its guest script into the checkout.
        status = _git(root, "status", "--porcelain", "--untracked-files=no")
        if status is None:
            raise ProvenanceError("git status failed; cannot tell whether the tree is dirty")
        return {"git_commit": head, "git_dirty": bool(status), "git_commit_source": "git"}
    if override:
        return {"git_commit": override, "git_dirty": None, "git_commit_source": "override"}
    raise ProvenanceError(
        "no git commit: not a git checkout (pass --git-commit <40 hex> or set BENCH_GIT_COMMIT)"
    )


def scale_required_roles(cells):
    roles = ["veerd", "veerctl"]
    if any(int(c.get("v05_nodes", 0)) > 0 or c.get("topology") == "mx-epoch" for c in cells):
        roles.append("veerd_v05")
    if any(int(c.get("v06_nodes", 0)) > 0 for c in cells):
        roles.append("veerd_v06")
    return roles


def ab_required_roles(systems):
    roles = ["veerd", "veerctl", "veer_ab_probe"]
    if any(s.startswith("babel") for s in systems):
        roles.append("babeld")
    return roles


def capture(repo_root, binaries, required, override=None, matrix=None):
    missing = [r for r in required if not binaries.get(r)]
    if missing:
        hint = ", ".join("--" + r.replace("_", "-") for r in missing)
        raise ProvenanceError(f"required binaries not supplied: {', '.join(missing)} ({hint})")
    record = {"schema_version": SCHEMA_VERSION, **git_info(repo_root, override)}
    record["binaries"] = {role: binary_entry(role, path) for role, path in binaries.items()}
    if matrix is not None:
        record["matrix_sha256"] = sha256_file(matrix)
    problems = validate(record, required, require_matrix=matrix is not None)
    if problems:
        raise ProvenanceError("; ".join(problems))
    return record


def validate(manifest, required, require_matrix=False, require_verified=False):
    """Returns the reasons the manifest does not identify its inputs (empty when complete)."""
    if not isinstance(manifest, dict):
        return ["manifest is missing or not a JSON object"]
    problems = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        problems.append(f"schema_version is not {SCHEMA_VERSION}")
    commit = manifest.get("git_commit")
    if not (isinstance(commit, str) and COMMIT_RE.fullmatch(commit)):
        problems.append(f"git_commit is not a full commit id: {commit!r}")
    binaries = manifest.get("binaries")
    if not isinstance(binaries, dict):
        binaries = {}
        problems.append("no binaries map")
    for role in sorted(set(required) | set(binaries)):
        entry = binaries.get(role)
        if not isinstance(entry, dict):
            problems.append(f"{role}: not recorded")
            continue
        sha = entry.get("sha256")
        if not (isinstance(sha, str) and SHA256_RE.fullmatch(sha)):
            problems.append(f"{role}: missing sha256")
        if role in HASH_ONLY:
            continue
        if role not in VERSIONED:
            problems.append(f"{role}: unknown role")
        elif not _version_ok(role, entry.get("version")):
            problems.append(f"{role}: missing or unexpected version {entry.get('version')!r}")
    versions = [
        str(binaries[r].get("version", "")).partition(" ")[2]
        for r in ("veerd", "veerctl")
        if isinstance(binaries.get(r), dict)
    ]
    if len(versions) == 2 and versions[0] != versions[1]:
        problems.append(f"veerd {versions[0]!r} and veerctl {versions[1]!r} differ")
    if require_matrix:
        sha = manifest.get("matrix_sha256")
        if not (isinstance(sha, str) and SHA256_RE.fullmatch(sha)):
            problems.append("missing matrix_sha256")
    if require_verified and manifest.get("binaries_verified") is not True:
        problems.append("binaries not verified after the run (aborted, or `verify` failed)")
    return problems


def verify(manifest, binaries):
    """Re-hashes the binaries after a run; a rebuild mid-run would invalidate the record."""
    recorded = manifest.get("binaries") or {}
    problems = [f"{r}: recorded but not re-checked" for r in sorted(set(recorded) - set(binaries))]
    for role, path in sorted(binaries.items()):
        want = (recorded.get(role) or {}).get("sha256")
        try:
            got = sha256_file(path)
        except OSError as e:
            problems.append(f"{role}: cannot re-hash: {e}")
            continue
        if got != want:
            problems.append(f"{role}: sha256 changed during the run")
    return problems


def provenance_lines(manifest, problems):
    """Markdown block printed by the analyzers."""
    m = manifest if isinstance(manifest, dict) else {}
    commit = m.get("git_commit") or m.get("git_sha") or "not recorded"
    if m.get("git_dirty"):
        commit += " (dirty tree)"
    if m.get("git_commit_source") == "override":
        commit += " (from --git-commit; tree not checked)"
    lines = ["## Provenance", ""]
    if problems:
        lines.append("**UNVERIFIED**: these figures cannot be tied to identified inputs.")
        lines.extend(f"- problem: {p}" for p in problems)
    lines.append(f"- Git commit: `{commit}`")
    for role, entry in sorted((m.get("binaries") or {}).items()):
        version = str(entry.get("version") or "no version").splitlines()[0]
        lines.append(f"- {role}: `{version}` sha256 `{entry.get('sha256', 'not recorded')}`")
    lines.append("")
    return lines


def _parse_binaries(specs):
    out = {}
    for spec in specs:
        role, sep, path = spec.partition("=")
        if not sep:
            raise ProvenanceError(f"--binary expects role=path, got {spec!r}")
        out[role] = path
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Record or re-check bench provenance.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--repo-root", required=True)
    cap.add_argument("--git-commit", default="")
    cap.add_argument("--binary", action="append", default=[], help="role=path")
    cap.add_argument("--require", action="append", default=[], help="required role")
    cap.add_argument("--cells", help="selected scale cells (JSON array)")
    cap.add_argument("--matrix", help="scale matrix file to hash")
    cap.add_argument("--systems", help="comma-separated A/B systems")
    cap.add_argument("--out", required=True)
    ver = sub.add_parser("verify")
    ver.add_argument("--manifest", required=True)
    ver.add_argument("--binary", action="append", default=[], help="role=path")
    args = ap.parse_args(argv)

    try:
        binaries = _parse_binaries(args.binary)
        if args.cmd == "verify":
            try:
                with open(args.manifest, encoding="utf-8") as f:
                    record = json.load(f)
            except (OSError, ValueError) as e:
                raise ProvenanceError(f"cannot read {args.manifest}: {e}") from e
            problems = verify(record, binaries)
            record.pop("binaries_verified", None)
            if not problems:
                record["binaries_verified"] = True
            with open(args.manifest, "w", encoding="utf-8") as f:
                f.write(json.dumps(record, indent=2) + "\n")
            if problems:
                raise ProvenanceError("; ".join(problems))
            return 0
        required = list(args.require)
        if args.cells:
            with open(args.cells, encoding="utf-8") as f:
                required += scale_required_roles(json.load(f))
        if args.systems is not None:
            required += ab_required_roles([s.strip() for s in args.systems.split(",")])
        if not required:
            raise ProvenanceError("nothing is required; pass --require, --cells or --systems")
        record = capture(args.repo_root, binaries, required, args.git_commit or None, args.matrix)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(json.dumps(record, indent=2) + "\n")
    except ProvenanceError as e:
        print(f"ERROR: bench provenance: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
