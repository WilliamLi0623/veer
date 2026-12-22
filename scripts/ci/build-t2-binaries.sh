#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the ci-fast host binaries used by the T2 real-kernel jobs.
#
# Usage: build-t2-binaries.sh [--fault-inject]
#
# The fault-inject veerd is built in the same `target/` as the regular one, so both reuse the
# third-party crates restored by rust-cache, and is then moved aside to target-fi/ci-fast/veerd.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if [[ "${1:-}" == "--fault-inject" ]]; then
  cargo build --profile ci-fast --locked -p veerd --features fault-inject
  install -D -m 0755 target/ci-fast/veerd target-fi/ci-fast/veerd
  grep -a -q "VEER_FI" target-fi/ci-fast/veerd || {
    echo "ERROR: target-fi/ci-fast/veerd was built without fault injection" >&2
    exit 1
  }
fi

cargo build --profile ci-fast --locked -p veerd -p veerctl -p veer-ab-probe
for b in veerd veerctl veer-ab-probe; do
  test -x "target/ci-fast/${b}"
done
if grep -a -q "VEER_FI" target/ci-fast/veerd; then
  echo "ERROR: target/ci-fast/veerd unexpectedly contains fault injection" >&2
  exit 1
fi
