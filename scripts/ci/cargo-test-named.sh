#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# `cargo test` that fails when no test ran: a name filter that matches nothing still exits 0.
set -euo pipefail
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
"${CARGO:-cargo}" test "$@" 2>&1 | tee "$log"
passed="$(awk '/^test result:/ { for (i = 2; i <= NF; i++) if ($i == "passed;") n += $(i - 1) } END { print n + 0 }' "$log")"
if (( passed == 0 )); then
  echo "ERROR: no test ran for: cargo test $*" >&2
  exit 1
fi
