#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

is_remove=1
case "${1:-}" in
    upgrade|1)
        is_remove=0
        ;;
esac

if [ "$is_remove" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    for unit in veerd.service te-agent.service te-probe.service; do
        systemctl stop "$unit" >/dev/null 2>&1 || true
        systemctl disable "$unit" >/dev/null 2>&1 || true
    done
fi
