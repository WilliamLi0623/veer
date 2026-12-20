#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

if [ ! -f /etc/srv6-lab/agent.toml ]; then
    echo "veer installed. Copy /etc/srv6-lab/agent.toml.example to /etc/srv6-lab/agent.toml (chmod 600), configure psk_hex and adjacencies, then enable te-agent.service."
fi
