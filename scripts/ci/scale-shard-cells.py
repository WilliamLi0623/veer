#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Print the comma-separated `ci-smoke` scale cells belonging to one CI shard.

Usage: scale-shard-cells.py <shard-prefix> <all-prefixes, space separated>

Fails if a ci-smoke cell in bench/scale/matrix.toml is not covered by exactly one shard, or if a
blind/demand pair is split: analyze.py silently skips the pairwise G5/G7 gates for unpaired cells.
"""
import sys
import tomllib
from pathlib import Path

shard, prefixes = sys.argv[1], sys.argv[2].split()
if shard not in prefixes:
    sys.exit(f"shard {shard!r} is not one of {prefixes}")

matrix = Path(__file__).resolve().parents[2] / "bench/scale/matrix.toml"
cells = tomllib.loads(matrix.read_text(encoding="utf-8"))["cells"]
owner = {}
for cell in cells:
    if "ci-smoke" not in cell.get("suite", []):
        continue
    owners = [p for p in prefixes if cell["id"].startswith(p)]
    if len(owners) != 1:
        sys.exit(f"ci-smoke cell {cell['id']} matches {len(owners)} CI shards {owners}, expected 1")
    owner[cell["id"]] = owners[0]

for cid, prefix in owner.items():
    twin = cid.replace("-blind", "-demand") if "-blind" in cid else cid.replace("-demand", "-blind")
    if twin == cid or owner.get(twin) != prefix:
        sys.exit(f"ci-smoke cell {cid} has no blind/demand counterpart in shard {prefix}")

selected = [cid for cid, prefix in owner.items() if prefix == shard]
if not selected:
    sys.exit(f"shard {shard!r} selects no cells")
print(",".join(selected))
