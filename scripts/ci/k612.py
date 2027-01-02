#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""The Debian trixie Linux 6.12 kernel package of the virtme suites.

  k612.py resolve <pick.json>             pick the newest 6.12.y of the package index
  k612.py fetch <pick.json> <cache-dir>   print the path of a SHA-256 checked .deb

A mirror that cannot be reached is a warning: the newest cached kernel is used instead. Each
cached .deb has its index hash beside it and is checked against it before every use.
"""

import gzip
import hashlib
import http.client
import json
import os
import pathlib
import re
import sys
import urllib.request
import zlib

# A body cut off by the mirror (IncompleteRead) is an HTTPException, not an OSError.
UNREACHABLE = (OSError, EOFError, http.client.HTTPException, zlib.error)

BASE = os.environ.get("K612_BASE_URL", "https://deb.debian.org/debian/")
INDEX = "dists/trixie/main/binary-amd64/Packages.gz"


def warn(message: str) -> None:
    print(f"::warning::{message}", file=sys.stderr)


def version_key(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", version)]


def download(path: str, timeout: int) -> bytes:
    return urllib.request.urlopen(BASE + path, timeout=timeout).read()


def newest(index: str) -> dict:
    found = []
    for stanza in index.split("\n\n"):
        f = dict(re.findall(r"^(Package|Version|Filename|SHA256):[ \t]*(\S+)", stanza, re.M))
        name = f.get("Package", "")
        if not re.match(r"linux-image-6\.12\.\d+\S*-amd64$", name):
            continue
        if any(x in name for x in ("-cloud-", "-rt-", "-dbg", "-unsigned")):
            continue
        if len(f) == 4 and re.fullmatch(r"[0-9a-f]{64}", f["SHA256"]):
            found.append(f)
    if not found:
        raise SystemExit("ERROR: the package index has no linux-image-6.12.*-amd64")
    best = max(found, key=lambda f: version_key(f["Version"]))
    return {"version": best["Version"], "filename": best["Filename"], "sha256": best["SHA256"]}


def resolve(pick: pathlib.Path) -> None:
    pick.unlink(missing_ok=True)
    try:
        index = gzip.decompress(download(INDEX, 30)).decode("utf-8", "replace")
    except UNREACHABLE as e:
        warn(f"Debian package index unreachable ({e}); the newest cached 6.12 kernel will be used")
        return
    best = newest(index)
    pick.write_text(json.dumps(best))
    # ':' and '~' may appear in a Debian version; keys take neither comma nor newline.
    version = best["version"].replace(",", "_")
    print(f"current 6.12 kernel: {version}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"version={version}\n")


def intact(deb: pathlib.Path, sha256: str | None = None) -> bool:
    side = deb.parent / (deb.name + ".sha256")
    if not deb.is_file() or (sha256 is None and not side.is_file()):
        return False
    return hashlib.sha256(deb.read_bytes()).hexdigest() == (sha256 or side.read_text().strip())


def fetch(pick: pathlib.Path, cache: pathlib.Path) -> tuple[pathlib.Path, bool]:
    """The .deb to boot, and whether it is the one the index names."""
    cache.mkdir(parents=True, exist_ok=True)
    if pick.is_file():
        want = json.loads(pick.read_text())
        deb = cache / pathlib.PurePosixPath(want["filename"]).name
        if intact(deb, want["sha256"]):
            (cache / (deb.name + ".sha256")).write_text(want["sha256"])
            return deb, True
        try:
            data = download(want["filename"], 120)
        except UNREACHABLE as e:
            warn(f"cannot download {deb.name} ({e}); trying the newest cached kernel")
        else:
            got = hashlib.sha256(data).hexdigest()
            if got != want["sha256"]:
                raise SystemExit(f"ERROR: {deb.name}: SHA-256 {got} is not {want['sha256']} of the index")
            for old in cache.glob("linux-image-*"):
                old.unlink()
            deb.write_bytes(data)
            (cache / (deb.name + ".sha256")).write_text(got)
            return deb, True
    for deb in sorted(cache.glob("linux-image-6.12*.deb"), key=lambda p: version_key(p.name), reverse=True):
        if intact(deb):
            warn(f"using the cached kernel {deb.name}, which may not be the current one")
            return deb, False
        warn(f"cached {deb.name} fails its SHA-256 check; ignored")
    raise SystemExit("ERROR: no 6.12 kernel: none downloaded and none intact in the cache")


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "resolve":
        resolve(pathlib.Path(argv[1]))
        return 0
    if len(argv) == 3 and argv[0] == "fetch":
        deb, current = fetch(pathlib.Path(argv[1]), pathlib.Path(argv[2]))
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                out.write(f"current={'true' if current else 'false'}\n")
        print(deb.as_posix())
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
