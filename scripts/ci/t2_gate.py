#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Decisions of kernel-t2.yml: whether a change needs the kernel suites, and the gate.

  t2_gate.py paths   NUL-separated changed files on stdin; prints run=true or run=false
  t2_gate.py gate    reads EVENT_NAME, CHANGES_RESULT, RUN, HOSTED_RESULT, SCALE_RESULT, LTS_RESULT
"""

import fnmatch
import os
import sys

# A pull request skips the suites only when every changed file matches one of these; `*` also
# matches `/`. Documentation, site and packaging text only: a path nobody listed still runs.
# packaging/keys/ must stay off the list, the suites verify a release download with it.
SKIP = (
    "*.md",
    "docs/*",
    "site/*",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    ".github/ISSUE_TEMPLATE/*",
    "packaging/aur/*",
    "packaging/systemd/*",
    "packaging/nfpm.yaml",
)


def run_needed(files: list[str]) -> bool:
    # An empty list means the diff told us nothing.
    return not files or any(not any(fnmatch.fnmatchcase(f, p) for p in SKIP) for f in files)


def gate(event: str, changes: str, run: str, suites: list[str]) -> tuple[bool, str]:
    if changes != "success":
        return False, f"the changes job did not succeed ({changes or 'no result'})"
    if run == "true":
        if all(r == "success" for r in suites):
            return True, "all kernel suites passed"
        return False, "one or more T2 shards did not succeed"
    if run != "false":
        return False, f"the changes job gave no verdict (run={run!r})"
    if event != "pull_request":
        return False, f"kernel suites may be skipped only in a pull request, not on {event or 'an unknown event'}"
    if all(r == "skipped" for r in suites):
        return True, "documentation, site or packaging text only: NO KERNEL SUITE RAN"
    return False, "the filter said skip, but a suite ran and did not end as skipped"


def main(argv: list[str]) -> int:
    if argv == ["paths"]:
        files = [f for f in sys.stdin.buffer.read().decode("utf-8", "replace").split("\0") if f]
        print(f"run={'true' if run_needed(files) else 'false'}")
        return 0
    if argv == ["gate"]:
        env = os.environ.get
        suites = [env("HOSTED_RESULT", ""), env("SCALE_RESULT", ""), env("LTS_RESULT", "")]
        ok, message = gate(env("EVENT_NAME", ""), env("CHANGES_RESULT", ""), env("RUN", ""), suites)
        print(f"hosted={suites[0]} scale={suites[1]} 6.12={suites[2]}")
        print(message if ok else f"ERROR: {message}")
        return 0 if ok else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
