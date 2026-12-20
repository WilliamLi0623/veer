#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

if [ -f /etc/srv6-lab/agent.toml ] && [ ! -f /etc/veer/veerd.toml ]; then
    echo "veer v0.2.0 migration notice: detected legacy /etc/srv6-lab/agent.toml."
    echo "  Legacy file was left untouched and transitional te-agent.service remains available."
    echo "  To migrate: cp /etc/srv6-lab/agent.toml /etc/veer/veerd.toml && chmod 600 /etc/veer/veerd.toml"
    echo "  Then switch units: systemctl disable --now te-agent.service && systemctl enable --now veerd.service"
elif [ ! -f /etc/veer/veerd.toml ]; then
    echo "veer installed. Copy /etc/veer/veerd.toml.example to /etc/veer/veerd.toml (chmod 600), configure psk_hex and adjacencies, then enable veerd.service."
fi
