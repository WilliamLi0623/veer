#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
