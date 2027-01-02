#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Decide whether the check runs of a commit allow a release.

For every required name the newest check run of GitHub Actions must be successful. Two of the
required checks aggregate other jobs and pass when those were skipped (or passed through), so the
jobs behind them are required too. Their names are read from the `needs` and `matrix` of the
workflow files of the checkout, which is the tagged commit.

Input: the output of `gh api --paginate repos/<r>/commits/<sha>/check-runs` (JSON objects, one
after another). Standard library only, so the workflow YAML is read with a small parser that
understands the forms these workflows use and fails on anything else.
"""

import argparse
import itertools
import json
import os
import re
import sys

# Workflow file -> name of its aggregate job.
AGGREGATES = {
    "ci.yml": "Rust Test, Clippy & Static Musl",
    "kernel-t2.yml": "T2 Real Kernel Gate",
}

# "eBPF Bytecode" also passes when it skipped the build. T1 is skipped as a whole job in that
# case (which is not success here), and when it runs it compiles every object.
REQUIRED = [
    "Rust Test, Clippy & Static Musl",
    "Synthetic Clock & Gauge Harness",
    "Release CPU & Latency Gates",
    "eBPF Bytecode",
    "Secret & Leak Guard",
    "Linux Kernel uAPI Constant Guard",
    "T1 Hosted Kernel Doctor & eBPF Verifier",
    "T2 Real Kernel Gate",
    "Commit Signature Guard",
]


class EvidenceError(Exception):
    pass


def _scalar(text):
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _inline_list(text):
    text = text.split(" #", 1)[0].strip()
    if not (text.startswith("[") and text.endswith("]")):
        return None
    return [_scalar(item) for item in text[1:-1].split(",") if item.strip()]


def parse_jobs(text):
    """Job id -> {name, needs, matrix} for the `jobs:` mapping of a workflow file."""
    jobs = {}
    job = None
    in_jobs = False
    in_matrix = False
    block_needs = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            in_jobs = body == "jobs:"
            continue
        if not in_jobs:
            continue
        if indent == 2 and body.endswith(":"):
            job = jobs[body[:-1]] = {"name": body[:-1], "needs": [], "matrix": {}}
            in_matrix = block_needs = False
            continue
        if job is None:
            continue
        if block_needs:
            if indent >= 4 and body.startswith("- "):
                job["needs"].append(_scalar(body[2:]))
                continue
            block_needs = False
        if indent <= 6:
            in_matrix = False
        if indent == 4:
            key, _, value = body.partition(":")
            if key == "name":
                job["name"] = _scalar(value)
            elif key == "needs":
                if not value.strip():
                    block_needs = True
                else:
                    items = _inline_list(value)
                    job["needs"] = items if items is not None else [_scalar(value)]
        elif indent == 6 and body == "matrix:":
            in_matrix = True
        elif in_matrix and indent == 8:
            key, _, value = body.partition(":")
            # Block lists stay None and fail in expand().
            job["matrix"][key] = _inline_list(value)
    return jobs


def expand(job_id, job):
    """The check run names of one job."""
    name = job["name"]
    keys = re.findall(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}", name)
    keys = list(dict.fromkeys(keys))
    # `include`, `exclude` and keys missing from the name would change the set of check runs unseen.
    extra = sorted(set(job["matrix"]) - set(keys))
    if extra:
        raise EvidenceError(f"job {job_id}: matrix keys that are not in its name: {', '.join(extra)}")
    values = []
    for key in keys:
        if not job["matrix"].get(key):
            raise EvidenceError(f"job {job_id}: matrix.{key} is not a plain inline list")
        values.append(job["matrix"][key])
    names = []
    for combo in itertools.product(*values):
        out = name
        for key, value in zip(keys, combo):
            out = re.sub(r"\$\{\{\s*matrix\." + re.escape(key) + r"\s*\}\}", lambda _: value, out)
        if "${{" in out:
            raise EvidenceError(f"job {job_id}: cannot resolve the name {name!r}")
        names.append(out)
    return names


def behind_aggregate(workflow_text, aggregate):
    """Names of the jobs that the aggregate job `needs`."""
    jobs = parse_jobs(workflow_text)
    found = [job for job in jobs.values() if job["name"] == aggregate]
    if len(found) != 1 or not found[0]["needs"]:
        raise EvidenceError(f"no single job named {aggregate!r} with `needs`")
    names = []
    for job_id in found[0]["needs"]:
        if job_id not in jobs:
            raise EvidenceError(f"{aggregate!r} needs the unknown job {job_id!r}")
        names += expand(job_id, jobs[job_id])
    return names


def required_names(workflow_dir):
    names = list(REQUIRED)
    for filename, aggregate in AGGREGATES.items():
        with open(os.path.join(workflow_dir, filename), encoding="utf-8") as fh:
            names += behind_aggregate(fh.read(), aggregate)
    return list(dict.fromkeys(names))


def load_check_runs(text):
    """The check runs of all pages, by id: a run created meanwhile shifts others to the next page."""
    decoder = json.JSONDecoder()
    runs, total, pos = {}, None, 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos == len(text):
            break
        try:
            page, pos = decoder.raw_decode(text, pos)
            runs.update((run["id"], run) for run in page["check_runs"])
            total = page["total_count"] if total is None else total
        except (ValueError, KeyError, TypeError) as err:
            raise EvidenceError(f"not a check-runs response: {err}") from err
    if total is None:
        raise EvidenceError("not a check-runs response: empty")
    if len(runs) < total:
        raise EvidenceError(f"got {len(runs)} of {total} check runs; paginate the request")
    return list(runs.values())


def failures(runs, required):
    """One message per required name whose newest check run is not a success."""
    newest = {}
    for run in runs:
        # Any app with checks:write can create a run with any name.
        if (run.get("app") or {}).get("slug") != "github-actions":
            continue
        # Check run ids grow with creation time.
        if run["name"] not in newest or run["id"] > newest[run["name"]]["id"]:
            newest[run["name"]] = run
    out = []
    for name in required:
        run = newest.get(name)
        if run is None:
            out.append(f"{name}: no check run")
        elif (run["status"], run["conclusion"]) != ("completed", "success"):
            out.append(f"{name}: newest run {run['id']} is {run['status']}/{run['conclusion']}")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("check_runs", help="check-runs JSON file, or - for stdin")
    parser.add_argument("--workflows", default=".github/workflows")
    args = parser.parse_args(argv)
    try:
        if args.check_runs == "-":
            text = sys.stdin.read()
        else:
            with open(args.check_runs, encoding="utf-8") as fh:
                text = fh.read()
        required = required_names(args.workflows)
        failed = failures(load_check_runs(text), required)
    except (EvidenceError, OSError) as err:
        print(f"ERROR: release evidence: {err}", file=sys.stderr)
        return 1
    for message in failed:
        print(f"ERROR: release evidence: {message}", file=sys.stderr)
    if failed:
        return 1
    print(f"Release evidence: {len(required)} required checks succeeded in their newest run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
