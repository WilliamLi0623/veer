#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Install apt packages on a GitHub-hosted runner without waiting minutes on a stalled mirror.
#
# Usage: apt-install.sh <package>...
#
# Only the download is time-limited, because interrupting dpkg could leave the runner half configured.
# After a slow or failed attempt the Azure mirror is skipped when the runner lists another one. The
# last attempt has no limit, so a slow network makes the job slow, not red.
set -euo pipefail

[[ $# -gt 0 ]] || { echo "Usage: $0 <package>..." >&2; exit 2; }

MIRRORS="${APT_MIRRORS_FILE:-/etc/apt/apt-mirrors.txt}"
LIMIT_S="${APT_LIMIT_S:-60}"
OPTS=(-o Acquire::Retries=2 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15)

download() {
  "$@" apt-get "${OPTS[@]}" update \
    && "$@" apt-get "${OPTS[@]}" install -y --no-install-recommends --download-only "${PKGS[@]}"
}

PKGS=("$@")
for attempt in 1 2 3; do
  if [[ "$attempt" -lt 3 ]]; then
    download sudo timeout -k 5 "$LIMIT_S" && break
  else
    download sudo && break
    echo "ERROR: could not download: ${PKGS[*]}" >&2
    exit 1
  fi
  echo "WARN: apt attempt ${attempt} failed or took more than ${LIMIT_S}s, retrying" >&2
  if [[ -f "$MIRRORS" ]] && grep -v azure "$MIRRORS" | grep -E '^[a-z]+://' >/dev/null; then
    sudo sed -i '/azure/d' "$MIRRORS"
  fi
done
sudo apt-get install -y --no-install-recommends "${PKGS[@]}"
